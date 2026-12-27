// Service worker: connects to the native host, enforces policy, and routes messages between the
// host, owned tab groups, the shared personal tab, and `chrome.debugger`.

import type { ChromeApi, ChromePort, ChromeTab, Debuggee, MessageSender } from "./chrome.ts";
import { extensionApi } from "./chrome.ts";
import type {
  AuthorizedLoginCredentialSource,
  AuthorizedLoginHandoffReason,
  AuthorizedLoginOutcome,
  AuthorizedLoginReport,
} from "./contract.generated.ts";
import { NATIVE_HOST_NAME, PROTOCOL_VERSION } from "./contract.generated.ts";
import type { BorrowedOwnerTab, PopupSource, SessionTitle } from "./groups.ts";
import {
  GroupRegistry,
  isBrowserInternalTab,
  OWNER_LEASE_ALARM,
  OwnerBorrowedRegistry,
  sha256Hex,
} from "./groups.ts";
import { HANDOFF_DONE, HandoffRequests, notifyOwner, PersonalTab } from "./handoff.ts";
import type { PostHandoffScope } from "./login.ts";
import { isTabSafePostHandoff, runAuthorizedLogin, safeHandoffMessage } from "./login.ts";
import type { EffectiveSettings, ManagedSettings, OwnerSettings } from "./policy.ts";
import {
  addProtectedDomain,
  assertUrlAllowed,
  CONSENT_REVISION,
  checkCdpAllowed,
  clampLoginTimeoutMs,
  isRestrictedUrl,
  isSameSite,
  isUrlProtected,
  matchesOwnerTabUrl,
  normalizeAuthenticatedUrlPrefix,
  overlaySettings,
  parseAllowedAuthOrigins,
  parseAllowedOrigin,
  parseManagedSettings,
  parseOwnerSettings,
  urlHost,
  validateAccountHint,
  validateLoginUrl,
  validateOwnerTabPurpose,
  validateRoutineConsentGrants,
} from "./policy.ts";
import type { PopupState } from "./popup.ts";
import type {
  CdpCommand,
  CleanupReportMessage,
  ExtensionMessage,
  HostMessage,
  HostPolicy,
  JsonObject,
  OwnershipProof,
  OwnerTabAttachRequest,
  OwnerTabDetachRequest,
  SessionLoginRequest,
  TabInfo,
} from "./protocol.ts";
import {
  describeError,
  ExtensionError,
  isObject,
  isTelemetryMode,
  MAX_MESSAGE_BYTES,
  PartAssembler,
  parseHostMessage,
} from "./protocol.ts";
import { DebuggerSupervisor, isAlreadyDetachedError, withTimeout } from "./restore.ts";

export { NATIVE_HOST_NAME } from "./contract.generated.ts";
export {
  checkCdpAllowed,
  isDomainProtected,
  isRestrictedUrl,
  RESTRICTED_SCHEMES,
} from "./policy.ts";

const SETTINGS_KEY = "ownerSettings";
const INSTALL_KEY = "installId";
const RECONNECT_ALARM = "reconnect";
/** One-shot alarm scheduled only while disconnected with positively verified owned sessions. */
export const ORPHAN_SWEEP_ALARM = "orphan-session-sweep";
const ORPHAN_SWEEP_DELAY_MINUTES = 1;
/** One-shot alarm scheduled only while closing sessions or discarded popups still have survivors. */
export const CLEANUP_RETRY_ALARM = "cleanup-survivor-retry";
const CLEANUP_RETRY_DELAY_MINUTES = 0.5;
/** Shortest period Chrome accepts. The alarm also wakes a service worker that Chrome stopped. */
const RECONNECT_ALARM_MINUTES = 0.5;
const MAX_BACKOFF_MS = 30_000;
const API_TIMEOUT_MS = 5_000;
const BLANK_COMMIT_TIMEOUT_MS = 2_000;
const BLANK_COMMIT_POLL_MS = 50;
const HANDSHAKE_TIMEOUT_MS = 10_000;
const RELOAD_DELAY_MS = 250;
const SESSION_BADGE_COLOR = "#0b57d0";
const SHARE_MENU = "share-tab";
const REVOKE_MENU = "revoke-tab";
const MAX_LOGIN_AUDIT_ENTRIES = 64;
const OWNED_GROUPS_STORAGE_KEY = "ownedGroups";
const CAPABILITIES = ["cdp", "tab_groups", "handoff", "owner_tabs", "session_login"];

/** Metadata-only audit entry for authorized logins; structurally omits passwords, cookies, queries, and account hints. */
export interface LoginAuditEntry {
  readonly session_id: string;
  readonly origin: string;
  readonly final_path: string;
  readonly outcome: AuthorizedLoginOutcome;
  readonly handoff_reason: AuthorizedLoginHandoffReason | null;
  readonly autofill_used: boolean;
  readonly consent_accepted: boolean;
  readonly recovered_popup: boolean;
  readonly elapsed_ms: number;
  readonly credential_source: AuthorizedLoginCredentialSource | null;
  readonly credential_id: string | null;
  readonly recorded_at: number;
}

export type ConnectionState =
  | "starting"
  | "consent_required"
  | "paused"
  | "policy_unreadable"
  | "host_unavailable"
  | "version_mismatch"
  | "host_disabled"
  | "ready";

interface PendingLoginHandoffScope extends PostHandoffScope {
  readonly sessionId: string;
}

interface ChildTarget {
  readonly tabId: number;
  readonly targetId: string;
  /** Child session that announced this one. Unset below the page itself. */
  readonly parentId: string | undefined;
  /** Host of its document, or an empty string while unknown. */
  host: string;
  /** Child session of a protected or foreign page. Nothing from it reaches the host. */
  blocked: boolean;
}

/** Navigation of a frame that the debugger announced. */
interface FrameNavigation {
  readonly frameId: unknown;
  readonly url: string;
  /** Known only once the document committed. */
  readonly parentId: unknown;
  /** The document already runs in the process of the reporting target. */
  readonly committed: boolean;
}

function frameNavigation(method: string, params: JsonObject): FrameNavigation | undefined {
  const { frame, request } = params;
  if (method === "Page.frameNavigated" && isObject(frame) && typeof frame.url === "string") {
    return { frameId: frame.id, url: frame.url, parentId: frame.parentId, committed: true };
  }
  const isDocument =
    (method === "Network.requestWillBeSent" && params.type === "Document") ||
    (method === "Fetch.requestPaused" && params.resourceType === "Document");
  return isDocument && isObject(request) && typeof request.url === "string"
    ? { frameId: params.frameId, url: request.url, parentId: undefined, committed: false }
    : undefined;
}

/** The brand is all an extension can see; the host knows the release channel from its parent. */
export function browserChannel(brands: readonly { brand: string }[]): string {
  const names = new Set(brands.map(({ brand }) => brand));
  if (names.has("Microsoft Edge")) {
    return "edge";
  }
  if (names.has("Brave")) {
    return "brave";
  }
  return names.has("Google Chrome") ? "chrome" : "chromium";
}

function addUtf8ByteLengthBounded(text: string, current: number, limit: number): number {
  const len = text.length;
  let total = current;
  // Every UTF-16 code unit encodes to at least 1 UTF-8 byte.
  if (total + len > limit) {
    return limit + 1;
  }
  for (let i = 0; i < len; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      total += 1;
    } else if (code < 0x800) {
      total += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < len) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        total += 4;
        i += 1;
      } else {
        total += 3;
      }
    } else {
      total += 3;
    }
    if (total > limit) {
      return total;
    }
  }
  return total;
}

/** Whether the UTF-8 text of a message alone exceeds the frame limit of the host. */
export function exceedsFrame(value: unknown, limit = MAX_MESSAGE_BYTES): boolean {
  if (Number.isNaN(limit)) {
    return false;
  }
  if (limit < 0) {
    return true;
  }
  const safeUtf16Threshold = Math.floor(limit / 3);
  if (typeof value === "string") {
    if (value.length > limit) {
      return true;
    }
    if (value.length <= safeUtf16Threshold) {
      return false;
    }
    return addUtf8ByteLengthBounded(value, 0, limit) > limit;
  }
  if (typeof value !== "object" || value === null) {
    return false;
  }

  // Pass 1: allocation-free UTF-16 length walk. Every UTF-16 code unit encodes to [1, 3] UTF-8
  // bytes, so utf16Total > limit guarantees an overflow and utf16Total <= floor(limit / 3)
  // guarantees the payload fits without scanning individual characters.
  let utf16Total = 0;
  const pending: object[] = [value];
  while (pending.length > 0) {
    const next = pending.pop();
    if (next === undefined) {
      continue;
    }
    if (Array.isArray(next)) {
      for (let i = 0; i < next.length; i += 1) {
        const child: unknown = next[i];
        if (typeof child === "string") {
          utf16Total += child.length;
          if (utf16Total > limit) {
            return true;
          }
        } else if (typeof child === "object" && child !== null) {
          pending.push(child);
        }
      }
    } else {
      const record = next as Record<string, unknown>;
      for (const key in record) {
        if (Object.hasOwn(record, key)) {
          const child = record[key];
          if (typeof child === "string") {
            utf16Total += child.length;
            if (utf16Total > limit) {
              return true;
            }
          } else if (typeof child === "object" && child !== null) {
            pending.push(child);
          }
        }
      }
    }
  }

  if (utf16Total <= safeUtf16Threshold) {
    return false;
  }

  // Pass 2: exact UTF-8 byte count when utf16Total falls in (floor(limit / 3), limit].
  let utf8Total = 0;
  pending.push(value);
  while (pending.length > 0) {
    const next = pending.pop();
    if (next === undefined) {
      continue;
    }
    if (Array.isArray(next)) {
      for (let i = 0; i < next.length; i += 1) {
        const child: unknown = next[i];
        if (typeof child === "string") {
          utf8Total = addUtf8ByteLengthBounded(child, utf8Total, limit);
          if (utf8Total > limit) {
            return true;
          }
        } else if (typeof child === "object" && child !== null) {
          pending.push(child);
        }
      }
    } else {
      const record = next as Record<string, unknown>;
      for (const key in record) {
        if (Object.hasOwn(record, key)) {
          const child = record[key];
          if (typeof child === "string") {
            utf8Total = addUtf8ByteLengthBounded(child, utf8Total, limit);
            if (utf8Total > limit) {
              return true;
            }
          } else if (typeof child === "object" && child !== null) {
            pending.push(child);
          }
        }
      }
    }
  }
  return false;
}

export class ExtensionController {
  private readonly api: ChromeApi;
  private readonly groups: GroupRegistry;
  private readonly personal: PersonalTab;
  private readonly borrowed: OwnerBorrowedRegistry;
  private readonly handoffs: HandoffRequests;
  private readonly supervisor: DebuggerSupervisor;
  private readonly assembler = new PartAssembler();
  private readonly pageUrls = new Map<number, string>();
  private readonly targetIds = new Map<number, string>();
  private readonly pendingPopups = new Map<number, PopupSource>();
  private readonly children = new Map<string, ChildTarget>();
  /** Host of each frame as last committed, by tab and by the frame ID of `webNavigation`. */
  private readonly frameHosts = new Map<number, Map<number, string>>();
  /** CDP frame IDs that show or load a protected page, by tab. */
  private readonly hiddenFrames = new Map<number, Set<string>>();
  /** Agent tabs on their way from a protected page to a blank one. The host sees them as closed. */
  private readonly isolated = new Set<number>();
  /** Tabs whose debugging the owner stopped, or that could not be restored. */
  private readonly stopped = new Set<number>();
  /** Sessions currently executing an extension-mediated secret-isolated login. */
  private readonly blindLoginSessions = new Set<string>();
  /** Tabs currently shielded by an active secret-isolated login barrier. */
  private readonly blindLoginTabs = new Set<number>();
  /** Tabs awaiting owner completion of a login handoff (CDP remains blocked session-wide until verified safe). */
  private readonly pendingLoginHandoffTabs = new Map<number, PendingLoginHandoffScope>();
  /** Tabs where the user clicked Done while still on a password/off-prefix page; re-checked on navigation. */
  private readonly handoffUserDoneWaitingSafe = new Set<number>();
  /** Tabs created or adopted during blind login whose initial `"created"` announcement was suppressed. */
  private readonly unannouncedBlindTabs = new Set<number>();
  /** Active abort controllers for in-flight authorized logins, keyed by sessionId. */
  private readonly activeLogins = new Map<string, AbortController>();
  /** Child popup tab IDs adopted during an active blind login, keyed by sessionId. */
  private readonly loginSpawnedTabs = new Map<string, Set<number>>();
  /** Bounded metadata-only login audit entries (empty whenever telemetryMode === "off"). */
  private readonly loginAudit: LoginAuditEntry[] = [];
  private tabEvents: Promise<void> = Promise.resolve();
  private initialized: Promise<void> = Promise.resolve();
  private owner: OwnerSettings = parseOwnerSettings(undefined);
  private managed: ManagedSettings = parseManagedSettings({});
  private hostPolicy: HostPolicy | undefined;
  private settings: EffectiveSettings;
  private state: ConnectionState = "starting";
  private port: ChromePort | undefined;
  private handshakeTimer: ReturnType<typeof setTimeout> | undefined;
  private retryTimer: ReturnType<typeof setTimeout> | undefined;
  private failures = 0;
  private identity: Promise<string> | undefined;
  private pendingUpdate: string | undefined;
  private loaded = false;
  private reloading = false;

  constructor(api: ChromeApi) {
    this.api = api;
    this.settings = overlaySettings(this.owner, this.managed, undefined);
    this.groups = new GroupRegistry(api, {
      onAdopted: (sessionId, tab, source) => {
        const tabId = tab.id ?? -1;
        if (this.blindLoginSessions.has(sessionId)) {
          if (tabId > 0) {
            this.blindLoginTabs.add(tabId);
            this.unannouncedBlindTabs.add(tabId);
            this.loginSpawnedTabs.get(sessionId)?.add(tabId);
          }
          return;
        }
        this.isolateIfHidden(tabId, tab.url, tab.pendingUrl, source.destination);
        if (!this.isolated.has(tabId)) this.reportTab(sessionId, "created", tab, source);
      },
      onReleased: (sessionId, tabId) => {
        this.tabReleased(sessionId, tabId);
      },
      onClaimed: (sessionId, tabId) => {
        if (!this.activeLogins.has(sessionId)) return;
        this.abortSessionLogin(sessionId);
        // Login attaches directly, so a tracked attachment may not exist.
        this.supervisor.detachStrict(tabId).catch(logFailure);
      },
      onReplaced: (sessionId, oldTabId, newTabId) => {
        this.tabReleased(sessionId, oldTabId);
        if (this.blindLoginSessions.has(sessionId)) {
          this.blindLoginTabs.add(newTabId);
          this.unannouncedBlindTabs.add(newTabId);
          return;
        }
        void this.reportLiveTab(sessionId, "created", newTabId);
      },
      onCleanupBacklog: () => {
        this.syncCleanupRetryAlarm().catch(logFailure);
      },
    });
    this.personal = new PersonalTab(api, {
      onGranted: (sessionId, tabId) => {
        this.granted(sessionId, tabId);
      },
      onRevoked: async (sessionId, tabId) => {
        if (sessionId !== undefined) {
          this.send({
            type: "handoff_state",
            session_id: sessionId,
            tab_id: tabId,
            state: "revoked",
          });
        }
        await Promise.allSettled([this.supervisor.detach(tabId), this.handoffs.clear(tabId)]);
        this.forgetTab(tabId);
      },
    });
    this.handoffs = new HandoffRequests(api, (sessionId, tabId) => {
      void this.handleHandoffUserDone(sessionId, tabId);
    });
    this.borrowed = new OwnerBorrowedRegistry(api, {
      strictIsolate: (tabId) => this.isolateBorrowedStrict(tabId),
      onDetached: async (lease, reason, tabPreserved) => {
        if (tabPreserved) {
          await Promise.allSettled([
            this.supervisor.isolate(lease.tabId),
            this.handoffs.clear(lease.tabId),
          ]);
        } else {
          this.supervisor.isolate(lease.tabId).catch(logFailure);
          await this.handoffs.clear(lease.tabId).catch(logFailure);
        }
        this.forgetTab(lease.tabId);
        this.send({
          type: "owner_tab_detached",
          lease_id: lease.leaseId,
          session_id: lease.sessionId,
          tab_id: lease.tabId,
          tab_preserved: tabPreserved,
          reason,
        });
        this.finishUpdateWhenIdle();
        this.broadcast();
      },
    });
    this.supervisor = new DebuggerSupervisor(api, {
      isAgentTab: (tabId) => this.groups.sessionOf(tabId) !== undefined,
      isBorrowedTab: (tabId) => this.borrowed.hasTab(tabId),
      mayReattach: (tabId) => this.mayReattachTab(tabId),
      onLost: (tabId, reason) => {
        this.debuggerLost(tabId, reason);
      },
    });
  }

  /** False until owner, managed policy, and host handshake all allow agent sessions. */
  get enabled(): boolean {
    return this.state === "ready";
  }

  /** Read-only view of bounded metadata-only login audit entries (empty when telemetry is off). */
  getLoginAuditEntries(): readonly LoginAuditEntry[] {
    return this.loginAudit;
  }

  /** Registers every listener synchronously, as Chrome requires to wake a service worker. */
  start(): Promise<void> {
    const { api } = this;
    this.initialized = this.initialize();
    const later = (task: () => unknown): void => {
      this.initialized.then(task).catch(logFailure);
    };
    /** For navigations: a protected page can commit while a queued task still waits. */
    const now = (task: () => void): void => {
      if (this.loaded) {
        task();
      } else {
        later(task);
      }
    };

    // Chrome runs the service worker after a browser start or an update only if it listens to
    // these events. Starting it is all they are needed for.
    api.runtime.onStartup.addListener(() => undefined);
    api.runtime.onInstalled.addListener(() => undefined);

    api.tabs.onCreated.addListener((tab) => {
      const tabId = tab.id;
      const openerTabId = tab.openerTabId;
      if (tabId === undefined || openerTabId === undefined) {
        return;
      }
      // Browser UI and extension tabs (such as Ctrl+T chrome://newtab/, about:newtab, or
      // popup.html) are never page-initiated popups of an agent tab.
      if (
        tab.pinned === true ||
        isRestrictedUrl(tab.pendingUrl ?? "") ||
        isRestrictedUrl(tab.url ?? "") ||
        isBrowserInternalTab(tab)
      ) {
        return;
      }
      later(async () => {
        await this.groups.adoptFromCreated(openerTabId, tab);
        if (this.groups.hasCleanupBacklog()) {
          await this.syncCleanupRetryAlarm();
        }
        if (this.groups.sessionOf(tabId) !== undefined) {
          this.isolateIfHidden(tabId, tab.url, tab.pendingUrl);
        }
      });
    });
    api.tabs.onUpdated.addListener((tabId, change, tab) => {
      later(() => this.tabUpdated(tabId, change, tab));
    });
    api.tabs.onRemoved.addListener((tabId) => {
      later(async () => {
        const removedPendingScope = this.pendingLoginHandoffTabs.get(tabId);
        const removedWasWaitingDone = this.handoffUserDoneWaitingSafe.has(tabId);
        this.clearBlindLoginTabState(tabId);
        const hadBacklog = this.groups.hasCleanupBacklog();
        await this.handoffs.clear(tabId);
        await this.groups.tabRemoved(tabId);
        if (hadBacklog && !this.groups.hasCleanupBacklog()) {
          await this.clearCleanupRetryAlarm();
        }
        await this.personal.tabRemoved(tabId);
        await this.borrowed.detachByTab(tabId, "tab_closed", true);
        if (
          removedPendingScope !== undefined &&
          removedWasWaitingDone &&
          !this.blindLoginSessions.has(removedPendingScope.sessionId)
        ) {
          await this.recheckWaitingHandoffTabs(removedPendingScope.sessionId);
        }
        this.finishUpdateWhenIdle();
        this.broadcast();
      });
    });
    api.tabs.onReplaced.addListener((added, removed) => {
      later(() => this.groups.tabReplaced(added, removed));
    });
    api.tabGroups.onCreated.addListener((group) => {
      later(() => this.groups.groupSeen(group));
    });
    api.tabGroups.onUpdated.addListener((group) => {
      later(() => this.groups.groupSeen(group));
    });
    api.tabGroups.onRemoved.addListener((group) => {
      later(() => this.groups.groupRemoved(group.id));
    });
    api.webNavigation.onCreatedNavigationTarget.addListener(({ sourceTabId, tabId, url }) => {
      later(async () => {
        await this.groups.adopt(sourceTabId, tabId, url);
        if (this.groups.hasCleanupBacklog()) {
          await this.syncCleanupRetryAlarm();
        }
        // Its navigation started before the tab had an owner.
        if (this.groups.sessionOf(tabId) !== undefined) {
          this.isolateIfHidden(tabId, url);
        }
      });
    });
    api.webNavigation.onBeforeNavigate.addListener(({ tabId, frameId, url }) => {
      now(() => {
        this.frameNavigates(tabId, frameId, url);
      });
    });
    api.webNavigation.onCommitted.addListener(({ tabId, frameId, url }) => {
      now(() => {
        this.frameCommitted(tabId, frameId, url);
      });
    });
    api.webNavigation.onCompleted.addListener(({ tabId, frameId }) => {
      if (frameId === 0) {
        later(async () => {
          await this.handoffs.pageLoaded(tabId);
          if (
            this.handoffUserDoneWaitingSafe.has(tabId) &&
            this.pendingLoginHandoffTabs.has(tabId) &&
            !this.blindLoginTabs.has(tabId)
          ) {
            const sessionId = this.sessionOf(tabId);
            if (sessionId !== undefined) {
              await this.handleHandoffUserDone(sessionId, tabId);
            }
          }
        });
      }
    });
    api.debugger.onEvent.addListener((source, method, params) => {
      this.debuggerEvent(source, method, params ?? {});
    });
    api.debugger.onDetach.addListener(({ tabId, sessionId }, reason) => {
      if (tabId !== undefined && sessionId === undefined) {
        this.forgetChildren(tabId);
        const hadAttachment = this.supervisor.hasAttachment(tabId);
        this.supervisor.handleDetach(tabId, reason);
        if (!hadAttachment && this.borrowed.isPendingDetach(tabId)) {
          this.debuggerLost(tabId, reason);
        }
      }
    });
    api.storage.onChanged.addListener((changes, area) => {
      if (area === "managed" || (area === "local" && SETTINGS_KEY in changes)) {
        later(() => this.reloadSettings());
      }
    });
    api.alarms.onAlarm.addListener(({ name }) => {
      if (name === RECONNECT_ALARM) {
        later(() => (this.state === "policy_unreadable" ? this.reloadSettings() : this.connect()));
      } else if (name === OWNER_LEASE_ALARM) {
        later(() => this.borrowed.sweepExpired());
      } else if (name === ORPHAN_SWEEP_ALARM) {
        later(async () => {
          if (this.port === undefined) {
            await this.closeAllOwnedTabs();
          }
        });
      } else if (name === CLEANUP_RETRY_ALARM) {
        later(() => this.retryPendingCleanup());
      }
    });
    api.notifications.onClicked.addListener((id) => {
      later(() => this.showHandoffTab(id));
    });
    api.notifications.onButtonClicked.addListener((id) => {
      later(() => this.handoffs.notificationDone(id));
    });
    api.contextMenus.onClicked.addListener(({ menuItemId }, tab) => {
      later(async () => {
        if (menuItemId === SHARE_MENU && tab !== undefined) {
          await this.shareTab(tab).catch(async (error: unknown) => {
            const choose = ExtensionError.from(error).code === "choose_session";
            const key = choose ? "shareChoose" : "requestFailed";
            await notifyOwner(this.api, "share-failed", this.api.i18n.getMessage(key));
          });
        } else if (menuItemId === REVOKE_MENU) {
          await this.personal.revoke();
        }
        this.broadcast();
      });
    });
    api.runtime.onUpdateAvailable.addListener(({ version }) => {
      later(() => {
        this.pendingUpdate = version;
        this.send({ type: "update_status", state: "pending", version });
        this.finishUpdateWhenIdle();
      });
    });
    api.runtime.onMessage.addListener((message, sender, respond) => {
      if (sender.id !== api.runtime.id || !isObject(message)) {
        return false;
      }
      if (message.type === HANDOFF_DONE) {
        const tabId = sender.tab?.id;
        if (tabId !== undefined) {
          later(() => this.handoffs.cardDone(tabId, message.handoffId));
        }
        return false;
      }
      if (!this.isPopup(sender)) {
        return false;
      }
      this.initialized
        .then(() => this.popupRequest(message))
        .then(respond, (error: unknown) => {
          respond({ state: this.popupState(), error: ExtensionError.from(error).code });
        });
      return true;
    });
    return this.initialized;
  }

  private async initialize(): Promise<void> {
    await this.createMenus().catch(logFailure);
    await this.reloadSettings();
  }

  private async createMenus(): Promise<void> {
    await this.call(this.api.contextMenus.removeAll());
    for (const [id, label] of [
      [SHARE_MENU, "shareTab"],
      [REVOKE_MENU, "revokeTab"],
    ] as const) {
      const title = this.api.i18n.getMessage(label);
      this.api.contextMenus.create({ id, title, contexts: ["action"] }, () => {
        // Reading `lastError` marks a duplicate item as handled.
        void this.api.runtime.lastError;
      });
    }
  }

  // Settings and connection

  private async reloadSettings(): Promise<void> {
    try {
      // Without the ownership proofs no session may start: saving would overwrite them.
      if (!this.loaded) {
        await this.groups.load();
        await this.personal.load();
        await this.borrowed.load();
        await this.handoffs.load();
        this.loaded = true;
        if (this.port === undefined && this.groups.activeCount > 0) {
          await this.scheduleOrphanSweepAlarm();
        }
        await this.syncCleanupRetryAlarm();
      }
      const [stored, policy] = await Promise.all([
        this.call(this.api.storage.local.get(SETTINGS_KEY)),
        this.call(this.api.storage.managed.get(null)),
      ]);
      this.owner = parseOwnerSettings(stored[SETTINGS_KEY]);
      this.managed = parseManagedSettings(policy);
    } catch (error) {
      logFailure(error);
      await this.stop("policy_unreadable");
      await this.scheduleAlarm();
      return;
    }
    const before = this.settings.telemetryMode;
    this.settings = overlaySettings(this.owner, this.managed, this.hostPolicy);
    this.protectPages();
    if (!this.settings.allowed) {
      await this.stop(this.settings.consented ? "paused" : "consent_required");
      await this.call(this.api.alarms.clear(RECONNECT_ALARM));
      return;
    }
    if (this.settings.telemetryMode !== before) {
      this.sendTelemetryMode();
    }
    if (!this.settings.allowTaskScopedOwnerTabs) {
      await this.borrowed.detachAll("policy_disabled");
    }
    await this.revokeIfProtected();
    await this.scheduleAlarm();
    if (this.port === undefined) {
      this.setState("starting");
      await this.connect();
    }
    this.broadcast();
  }

  private scheduleAlarm(): Promise<void> {
    return this.api.alarms.create(RECONNECT_ALARM, { periodInMinutes: RECONNECT_ALARM_MINUTES });
  }

  private async scheduleOrphanSweepAlarm(): Promise<void> {
    if (this.port === undefined && this.groups.activeCount > 0) {
      await this.call(
        this.api.alarms.create(ORPHAN_SWEEP_ALARM, {
          delayInMinutes: ORPHAN_SWEEP_DELAY_MINUTES,
        }),
      ).catch(logFailure);
    }
  }

  private async clearOrphanSweepAlarm(): Promise<void> {
    await this.call(this.api.alarms.clear(ORPHAN_SWEEP_ALARM)).catch(logFailure);
  }

  private async syncCleanupRetryAlarm(): Promise<void> {
    if (this.groups.hasCleanupBacklog()) {
      await this.call(
        this.api.alarms.create(CLEANUP_RETRY_ALARM, {
          delayInMinutes: CLEANUP_RETRY_DELAY_MINUTES,
        }),
      ).catch(logFailure);
    } else {
      await this.clearCleanupRetryAlarm();
    }
  }

  private async clearCleanupRetryAlarm(): Promise<void> {
    await this.call(this.api.alarms.clear(CLEANUP_RETRY_ALARM)).catch(logFailure);
  }

  /**
   * End all agent access now. On explicit user pause, close positively verified same-browser-run
   * owned agent tabs while keeping `owner_borrowed`, `personal`, and `owner_review` untouched.
   */
  private async stop(state: ConnectionState): Promise<void> {
    // A disconnected port does not prove that the previous pause finished cleanup.
    const alreadyStopped =
      this.state === state && this.port === undefined && this.groups.activeCount === 0;
    this.setState(state);
    this.abortAllActiveLogins();
    await this.borrowed.detachAll("kill_switch");
    const { port } = this;
    this.closePort();
    port?.disconnect();
    await Promise.allSettled([this.personal.revoke(), this.supervisor.detachAll()]);
    if (state === "paused" && !alreadyStopped) {
      await this.closeAllOwnedTabs();
    }
    this.broadcast();
  }

  private closePort(): void {
    this.port = undefined;
    this.hostPolicy = undefined;
    this.assembler.clear();
    clearTimeout(this.handshakeTimer);
    clearTimeout(this.retryTimer);
  }

  private async connect(): Promise<void> {
    if (this.port !== undefined || !this.settings.allowed) {
      return;
    }
    const installId = await this.installId();
    const profileKey = (await sha256Hex(`profile:${installId}`)).slice(0, 32);
    // Another caller may have connected, or the owner paused, during the awaits above.
    if (this.port !== undefined || !this.settings.allowed) {
      return;
    }
    const port = this.api.runtime.connectNative(NATIVE_HOST_NAME);
    this.port = port;
    port.onDisconnect.addListener(() => {
      const reason = this.api.runtime.lastError?.message;
      this.hostDisconnected(port, reason ?? "host closed the connection");
    });
    port.onMessage.addListener((message) => {
      if (this.port === port) {
        this.receive(message);
      }
    });
    this.handshakeTimer = setTimeout(() => {
      port.disconnect();
      this.hostDisconnected(port, "handshake timed out");
    }, HANDSHAKE_TIMEOUT_MS);
    const { userAgentData } = navigator as Navigator & {
      userAgentData?: { brands: { brand: string }[] };
    };
    this.send({
      type: "hello",
      protocol_version: PROTOCOL_VERSION,
      extension_version: this.api.runtime.getManifest().version,
      install_id: installId,
      browser_channel: browserChannel(userAgentData?.brands ?? []),
      profile_key: profileKey,
      capabilities: CAPABILITIES,
      active_session_ids: this.groups.sessionIds(),
    });
  }

  private hostDisconnected(port: ChromePort, reason: string): void {
    if (this.port !== port) {
      return;
    }
    console.info(`native host disconnected: ${reason}`);
    this.abortAllActiveLogins();
    this.closePort();
    if (this.state !== "version_mismatch") {
      this.setState("host_unavailable");
    }
    this.borrowed
      .detachAll("host_disconnected")
      .finally(() => this.supervisor.detachAll().catch(logFailure))
      .catch(logFailure);
    if (this.groups.activeCount > 0) {
      this.scheduleOrphanSweepAlarm().catch(logFailure);
    } else {
      this.clearOrphanSweepAlarm().catch(logFailure);
    }
    this.failures += 1;
    const delay = Math.min(1_000 * 2 ** (this.failures - 1), MAX_BACKOFF_MS);
    this.retryTimer = setTimeout(() => {
      this.connect().catch(logFailure);
    }, delay);
    this.broadcast();
  }

  /** Shared by parallel connection attempts, which would otherwise each create an identity. */
  private installId(): Promise<string> {
    this.identity ??= this.loadInstallId().catch((error: unknown) => {
      this.identity = undefined;
      throw error;
    });
    return this.identity;
  }

  private async loadInstallId(): Promise<string> {
    const stored = await this.call(this.api.storage.local.get(INSTALL_KEY));
    const known = stored[INSTALL_KEY];
    if (typeof known === "string") {
      return known;
    }
    const created = crypto.randomUUID();
    await this.call(this.api.storage.local.set({ [INSTALL_KEY]: created }));
    return created;
  }

  // Host messages

  private receive(raw: unknown): void {
    try {
      const complete = isObject(raw) && raw.type === "part" ? this.assembler.accept(raw) : raw;
      if (complete === undefined) {
        return;
      }
      const message = parseHostMessage(complete);
      if (message !== undefined) {
        this.handle(message);
      }
    } catch (error) {
      logFailure(error);
    }
  }

  private handle(message: HostMessage): void {
    switch (message.type) {
      case "hello_ack":
        this.handshake(message.protocolVersion, message.policy, message.reconcileOrphanSessions);
        return;
      case "policy_update":
        if (this.hostPolicy !== undefined) {
          this.applyHostPolicy(message.policy);
        }
        return;
      case "ping":
        this.send({ type: "pong", ts_ms: message.tsMs });
        return;
      case "cdp_command":
        this.answerCommand(message.command);
        return;
      case "session_open":
        this.openSession(message).catch((error: unknown) => {
          this.send({
            type: "session_opened",
            session_id: message.proof.sessionId,
            error: ExtensionError.from(error).toWire(),
          });
        });
        return;
      case "session_close":
        this.answerCleanup(message.proof, () => this.closeSession(message.proof, message.keepTabs));
        return;
      case "reclaim_verify":
        this.answerCleanup(message.proof, () => this.groups.verify(message.proof));
        return;
      case "handoff_request":
        this.requestHandoff(message.sessionId, message.tabId, message.message).catch(
          (error: unknown) => {
            logFailure(error);
            this.send({
              type: "handoff_state",
              session_id: message.sessionId,
              tab_id: message.tabId,
              state: "revoked",
            });
          },
        );
        return;
      case "owner_tab_attach":
        this.attachOwnerTab(message.request).catch((error: unknown) => {
          this.send({
            type: "owner_tab_attached",
            lease_id: message.request.leaseId,
            session_id: message.request.proof.sessionId,
            error: ExtensionError.from(error).toWire(),
          });
        });
        return;
      case "owner_tab_detach":
        this.detachOwnerTab(message.request).catch((error: unknown) => {
          const lease =
            this.borrowed.byLease(message.request.leaseId) ??
            this.borrowed.bySession(message.request.leaseId);
          this.send({
            type: "owner_tab_detached",
            lease_id: message.request.leaseId,
            session_id: message.request.proof.sessionId,
            tab_id: lease?.tabId ?? 0,
            error: ExtensionError.from(error).toWire(),
          });
        });
        return;
      case "owner_tab_audit_query":
        this.send({
          type: "owner_tab_audit_result",
          request_id: message.requestId,
          entries: this.borrowed.auditEntries(message.limit),
        });
        return;
      case "session_login":
        this.sessionLogin(message.request).catch((error: unknown) => {
          this.send({
            type: "session_login_result",
            request_id: message.request.requestId,
            session_id: message.request.proof.sessionId,
            error: ExtensionError.from(error).toWire(),
          });
        });
    }
  }

  private handshake(
    version: number,
    policy: HostPolicy,
    reconcileOrphanSessions: string[] | undefined,
  ): void {
    clearTimeout(this.handshakeTimer);
    if (version !== PROTOCOL_VERSION) {
      const { port } = this;
      this.setState("version_mismatch");
      port?.disconnect();
      if (port !== undefined) {
        this.hostDisconnected(port, `unsupported protocol version ${version}`);
      }
      return;
    }
    this.failures = 0;
    this.clearOrphanSweepAlarm().catch(logFailure);
    this.applyHostPolicy(policy);
    // Mixed-version fail-closed safety: absent `reconcile_orphan_sessions` (`undefined`) from an
    // older host NEVER authorizes closure; only explicitly listed verified sessions are closed.
    if (
      policy.enabled &&
      reconcileOrphanSessions !== undefined &&
      reconcileOrphanSessions.length > 0
    ) {
      this.reconcileOrphanSessions(reconcileOrphanSessions).catch(logFailure);
    }
    if (this.settings.telemetryMode !== policy.telemetryMode) {
      this.sendTelemetryMode();
    }
    if (this.pendingUpdate !== undefined) {
      this.send({ type: "update_status", state: "pending", version: this.pendingUpdate });
    }
  }

  private applyHostPolicy(policy: HostPolicy): void {
    this.hostPolicy = policy;
    // Applied before the next message, so no command can slip past a newly protected domain.
    this.settings = overlaySettings(this.owner, this.managed, policy);
    this.protectPages();
    this.setState(policy.enabled ? "ready" : "host_disabled");
    if (!policy.enabled) {
      this.abortAllActiveLogins();
      this.borrowed
        .detachAll("host_disabled")
        .finally(() => this.supervisor.detachAll().catch(logFailure))
        .catch(logFailure);
      this.closeAllOwnedTabs().catch(logFailure);
    }
    this.revokeIfProtected()
      .then(() => {
        this.broadcast();
      })
      .catch(logFailure);
  }

  private async beforeCloseOwned(owned: number[], sessionId: string): Promise<void> {
    await this.personal.release(sessionId);
    await Promise.allSettled(
      owned.flatMap((tabId) => [this.supervisor.detach(tabId), this.handoffs.clear(tabId)]),
    );
  }

  private async reconcileOrphanSessions(ids: readonly string[]): Promise<void> {
    const results = await this.groups.closeOrphanSessions(ids, (owned, sessionId) =>
      this.beforeCloseOwned(owned, sessionId),
    );
    for (const { closedTabs } of results) {
      for (const tabId of closedTabs) {
        this.clearBlindLoginTabState(tabId);
        this.forgetTab(tabId);
      }
    }
    await this.syncCleanupRetryAlarm();
    if (results.length > 0) {
      this.finishUpdateWhenIdle();
      this.broadcast();
    }
  }

  private async closeAllOwnedTabs(): Promise<void> {
    const results = await this.groups
      .closeAllOwned((owned, sessionId) => this.beforeCloseOwned(owned, sessionId))
      .finally(() => this.syncCleanupRetryAlarm());
    for (const { closedTabs } of results) {
      for (const tabId of closedTabs) {
        this.clearBlindLoginTabState(tabId);
        this.forgetTab(tabId);
      }
    }
    if (this.groups.activeCount === 0) {
      await this.clearOrphanSweepAlarm();
    }
    if (results.length > 0) {
      this.finishUpdateWhenIdle();
      this.broadcast();
    }
  }

  private async retryPendingCleanup(): Promise<void> {
    // The previous alarm was consumed even if Chrome rejects the storage or tab call.
    const { closedTabs } = await this.groups
      .retryPendingCleanup((owned, sessionId) => this.beforeCloseOwned(owned, sessionId))
      .finally(() => this.syncCleanupRetryAlarm());
    for (const tabId of closedTabs) {
      this.clearBlindLoginTabState(tabId);
      this.forgetTab(tabId);
    }
    if (this.groups.activeCount === 0) {
      await this.clearOrphanSweepAlarm();
    }
    this.finishUpdateWhenIdle();
    this.broadcast();
  }

  private sendTelemetryMode(): void {
    if (this.hostPolicy !== undefined) {
      this.send({ type: "settings_update", telemetry_mode: this.settings.telemetryMode });
    }
  }

  private requireEnabled(): void {
    if (!this.enabled) {
      throw new ExtensionError("browser_unavailable", `extension is not ready: ${this.state}`);
    }
  }

  private async openSession(message: HostMessage & { type: "session_open" }): Promise<void> {
    this.requireEnabled();
    if (this.pendingUpdate !== undefined) {
      throw new ExtensionError("handoff_in_progress", "an extension update is waiting");
    }
    const { proof, explicitHandoff } = message;
    if (explicitHandoff) {
      const tabId = await this.personal.open(proof, message.groupTitle);
      const tabs = tabId === undefined ? [] : [await this.describeTab(tabId)];
      this.send({ type: "session_opened", session_id: proof.sessionId, group_id: -1, tabs });
      if (tabId === undefined) {
        await notifyOwner(this.api, "share-request", this.api.i18n.getMessage("shareRequest"));
      }
    } else {
      if (this.personal.hasSession(proof.sessionId) || this.borrowed.hasSession(proof.sessionId)) {
        throw new ExtensionError("invalid_configuration", "session is already open");
      }
      let groupId: number;
      try {
        ({ groupId } = await this.groups.open(proof, message.groupTitle, message.groupColor, {
          useTabGroups: this.settings.useTabGroups,
        }));
      } catch (error) {
        if (this.groups.hasCleanupBacklog()) {
          await this.syncCleanupRetryAlarm();
        }
        throw error;
      }
      const tabs = await Promise.all(
        this.groups.tabIds(proof.sessionId).map((tabId) => this.describeTab(tabId)),
      );
      this.send({
        type: "session_opened",
        session_id: proof.sessionId,
        group_id: groupId,
        tabs,
      });
      const shared = await this.personal.claim(proof.sessionId);
      if (shared !== undefined) {
        this.granted(proof.sessionId, shared);
      }
    }
    this.broadcast();
  }

  private answerCleanup(
    proof: OwnershipProof,
    operation: () => Promise<CleanupReportMessage>,
  ): void {
    operation()
      .catch((error: unknown): CleanupReportMessage => {
        logFailure(error);
        // The browser did not confirm anything, so every recorded tab counts as a survivor.
        return {
          type: "cleanup_report",
          session_id: proof.sessionId,
          generation: proof.generation,
          reclaim_digest: proof.reclaimDigest,
          closed_tabs: [],
          surviving_tabs: this.groups.tabIds(proof.sessionId),
          owner_review_groups: [],
        };
      })
      .then((report) => {
        this.send(report);
        this.finishUpdateWhenIdle();
        this.broadcast();
      })
      .catch(logFailure);
  }

  private async closeSession(
    proof: OwnershipProof,
    keepTabs: boolean,
  ): Promise<CleanupReportMessage> {
    this.abortSessionLogin(proof.sessionId);
    const borrowed = this.borrowed.bySession(proof.sessionId);
    if (borrowed !== undefined) {
      // Never-close invariant: borrowed owner tabs strictly detach chrome.debugger ONLY.
      await this.borrowed.detach(borrowed.leaseId, "normal", proof);
      return this.groups.verify(proof);
    }
    if (await this.personal.close(proof)) {
      return this.groups.verify(proof);
    }
    const tabIds = this.groups.tabIds(proof.sessionId);
    const report = await this.groups.close(proof, keepTabs, async (owned) => {
      await this.beforeCloseOwned(owned, proof.sessionId);
    });
    for (const tabId of report.closed_tabs) {
      this.clearBlindLoginTabState(tabId);
      this.forgetTab(tabId);
    }
    if (report.surviving_tabs.length === 0) {
      for (const tabId of tabIds) {
        this.clearBlindLoginTabState(tabId);
        this.forgetTab(tabId);
      }
      const leftoverPending = [...this.pendingLoginHandoffTabs.entries()].filter(
        ([, scope]) => scope.sessionId === proof.sessionId,
      );
      for (const [pendingTabId] of leftoverPending) {
        this.clearBlindLoginTabState(pendingTabId);
      }
    }
    await this.syncCleanupRetryAlarm();
    return report;
  }

  private async attachOwnerTab(request: OwnerTabAttachRequest): Promise<void> {
    this.requireEnabled();
    if (this.pendingUpdate !== undefined) {
      throw new ExtensionError("handoff_in_progress", "an extension update is waiting");
    }
    if (!this.settings.allowTaskScopedOwnerTabs) {
      throw new ExtensionError("unauthorized_caller", "task-scoped owner-tab access is disabled");
    }
    if (
      this.groups.tabIds(request.proof.sessionId).length > 0 ||
      this.personal.hasSession(request.proof.sessionId)
    ) {
      throw new ExtensionError("invalid_configuration", "session is already open");
    }
    const totalActiveSessions =
      this.groups.activeCount + this.personal.titles.length + this.borrowed.activeCount;
    const { lease, tab } = await this.borrowed.attach(request, {
      protectedDomains: this.settings.protectedDomains,
      isExcludedTab: (tabId) =>
        this.groups.sessionOf(tabId) !== undefined || this.personal.sharedTabId === tabId,
      totalActiveSessions,
    });
    const info = await this.describeTab(lease.tabId, tab);
    this.stopped.delete(lease.tabId);
    this.send({
      type: "owner_tab_attached",
      lease_id: lease.leaseId,
      session_id: lease.sessionId,
      tab: info,
      allowed_origin: lease.allowedOrigin,
      granted_at_unix_ms: lease.grantedAt,
      expires_at_unix_ms: lease.expiresAt,
    });
    this.broadcast();
  }

  private async isolateBorrowedStrict(tabId: number): Promise<void> {
    try {
      await this.supervisor.isolateStrict(tabId);
    } catch (error) {
      // Block further agent commands immediately even while detach confirmation is pending.
      this.stopped.add(tabId);
      throw error;
    }
  }

  private async detachOwnerTab(request: OwnerTabDetachRequest): Promise<void> {
    // Never let an untrusted caller spoof internal tab-closure semantics or audit logs.
    const reason =
      request.reason.trim().toLowerCase() === "tab_closed" ? "caller_requested" : request.reason;
    const detached = await this.borrowed.detach(request.leaseId, reason, request.proof);
    if (detached === undefined) {
      // Already detached (e.g. by owner or expiry): confirm detach-only without failing.
      this.send({
        type: "owner_tab_detached",
        lease_id: request.leaseId,
        session_id: request.proof.sessionId,
        tab_id: 0,
        tab_preserved: true,
        reason,
      });
    }
  }

  private granted(sessionId: string, tabId: number): void {
    this.stopped.delete(tabId);
    this.send({ type: "handoff_state", session_id: sessionId, tab_id: tabId, state: "granted" });
    // Carries the target ID, which `handoff_state` has no field for.
    void this.reportLiveTab(sessionId, "updated", tabId);
  }

  private async requestHandoff(sessionId: string, tabId: number, message: string): Promise<void> {
    this.requireEnabled();
    this.requireAccess(sessionId, tabId);
    await this.handoffs.request(sessionId, tabId, message);
  }

  // Secret-isolated authorized native-autofill login

  private hasPendingLoginHandoffForSession(sessionId: string): boolean {
    for (const scope of this.pendingLoginHandoffTabs.values()) {
      if (scope.sessionId === sessionId) {
        return true;
      }
    }
    return false;
  }

  private isBlindProtected(sessionId: string | undefined, tabId: number | undefined): boolean {
    if (
      sessionId !== undefined &&
      (this.blindLoginSessions.has(sessionId) || this.hasPendingLoginHandoffForSession(sessionId))
    ) {
      return true;
    }
    return (
      tabId !== undefined &&
      (this.blindLoginTabs.has(tabId) || this.pendingLoginHandoffTabs.has(tabId))
    );
  }

  private clearBlindLoginTabState(tabId: number): void {
    this.blindLoginTabs.delete(tabId);
    this.pendingLoginHandoffTabs.delete(tabId);
    this.handoffUserDoneWaitingSafe.delete(tabId);
    this.unannouncedBlindTabs.delete(tabId);
    for (const spawned of this.loginSpawnedTabs.values()) {
      spawned.delete(tabId);
    }
  }

  private abortSessionLogin(sessionId: string): void {
    const controller = this.activeLogins.get(sessionId);
    if (controller !== undefined) {
      // Let sessionLogin()'s catch block finish detaching & blanking/closing tabs before
      // releaseBarrier() clears blindLoginSessions and blindLoginTabs (zero-gap barrier).
      controller.abort();
      return;
    }
    this.blindLoginSessions.delete(sessionId);
    const spawned = this.loginSpawnedTabs.get(sessionId);
    if (spawned !== undefined) {
      for (const tabId of spawned) {
        this.blindLoginTabs.delete(tabId);
      }
      this.loginSpawnedTabs.delete(sessionId);
    }
  }

  private abortAllActiveLogins(): void {
    const sessions = new Set<string>([
      ...this.activeLogins.keys(),
      ...this.blindLoginSessions,
      ...this.loginSpawnedTabs.keys(),
    ]);
    for (const sessionId of sessions) {
      this.abortSessionLogin(sessionId);
    }
  }

  private async verifyOwnedGroupProof(proof: OwnershipProof): Promise<void> {
    if (
      proof.generation === "" ||
      !/^[0-9a-f]{64}$/.test(proof.reclaimDigest) ||
      (await sha256Hex(proof.generation)) !== proof.reclaimDigest
    ) {
      throw new ExtensionError("unauthorized_caller", "invalid session ownership proof");
    }
    const stored = await this.call(this.api.storage.session.get(OWNED_GROUPS_STORAGE_KEY));
    const groups = Array.isArray(stored[OWNED_GROUPS_STORAGE_KEY])
      ? stored[OWNED_GROUPS_STORAGE_KEY]
      : [];
    const matched = groups.some(
      (entry) =>
        isObject(entry) &&
        entry.sessionId === proof.sessionId &&
        entry.reclaimDigest === proof.reclaimDigest &&
        entry.closing !== true,
    );
    if (!matched) {
      throw new ExtensionError(
        "unauthorized_caller",
        "session proof does not match an owned group",
      );
    }
  }

  private recordLoginAudit(report: AuthorizedLoginReport): void {
    if (this.settings.telemetryMode === "off") {
      return;
    }
    this.loginAudit.unshift({
      session_id: report.session_id,
      origin: report.final_origin,
      final_path: report.final_path,
      outcome: report.outcome,
      handoff_reason: report.handoff_reason,
      autofill_used: report.autofill_used,
      consent_accepted: report.consent_accepted,
      recovered_popup: report.recovered_popup,
      elapsed_ms: report.elapsed_ms,
      credential_source: report.credential_source ?? null,
      credential_id: report.credential_id ?? null,
      recorded_at: Date.now(),
    });
    if (this.loginAudit.length > MAX_LOGIN_AUDIT_ENTRIES) {
      this.loginAudit.length = MAX_LOGIN_AUDIT_ENTRIES;
    }
  }

  private async waitForBlankCommit(tabId: number): Promise<boolean> {
    const deadline = Date.now() + BLANK_COMMIT_TIMEOUT_MS;
    for (;;) {
      const remainingForCall = Math.max(100, Math.min(API_TIMEOUT_MS, deadline - Date.now()));
      let tab: ChromeTab | undefined;
      try {
        tab = await withTimeout(this.api.tabs.get(tabId), remainingForCall, "blank commit lookup");
      } catch (error) {
        if (isAlreadyDetachedError(error)) {
          return true;
        }
        tab = undefined;
      }
      if (
        tab !== undefined &&
        tab.url === "about:blank" &&
        (tab.pendingUrl === undefined ||
          tab.pendingUrl === "" ||
          tab.pendingUrl === "about:blank") &&
        tab.status !== "loading"
      ) {
        return true;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        return false;
      }
      await new Promise<void>((resolve) => {
        setTimeout(resolve, Math.min(BLANK_COMMIT_POLL_MS, remaining));
      });
    }
  }

  private async releaseVerifiedHandoffTab(sessionId: string, tabId: number): Promise<void> {
    if (!this.pendingLoginHandoffTabs.delete(tabId)) {
      return;
    }
    this.handoffUserDoneWaitingSafe.delete(tabId);
    await this.handoffs.clear(tabId).catch(logFailure);
    if (this.groups.owns(sessionId, tabId)) {
      const eventKind = this.unannouncedBlindTabs.delete(tabId) ? "created" : "updated";
      await this.reportLiveTab(sessionId, eventKind, tabId);
      await this.tabEvents;
    } else {
      this.unannouncedBlindTabs.delete(tabId);
    }
    this.send({
      type: "handoff_state",
      session_id: sessionId,
      tab_id: tabId,
      state: "user_done",
    });
  }

  private async recheckSiblingPendingHandoffTabs(
    sessionId: string,
    excludeTabId?: number,
  ): Promise<void> {
    const siblingPending = [...this.pendingLoginHandoffTabs.entries()].filter(
      ([otherId, otherScope]) => otherScope.sessionId === sessionId && otherId !== excludeTabId,
    );
    for (const [otherId, otherScope] of siblingPending) {
      if (!this.groups.owns(sessionId, otherId)) {
        await this.releaseVerifiedHandoffTab(sessionId, otherId);
        continue;
      }
      const otherSafe = await isTabSafePostHandoff(
        this.api,
        otherId,
        this.settings.protectedDomains,
        (id) => this.supervisor.detachStrict(id),
        otherScope,
      );
      if (!this.pendingLoginHandoffTabs.has(otherId)) {
        continue;
      }
      if (otherSafe) {
        await this.releaseVerifiedHandoffTab(sessionId, otherId);
      } else {
        this.handoffUserDoneWaitingSafe.add(otherId);
      }
    }
  }

  private async recheckWaitingHandoffTabs(sessionId: string): Promise<void> {
    const waiting = [...this.pendingLoginHandoffTabs.entries()].filter(
      ([otherId, otherScope]) =>
        otherScope.sessionId === sessionId && this.handoffUserDoneWaitingSafe.has(otherId),
    );
    for (const [otherId, otherScope] of waiting) {
      if (!this.groups.owns(sessionId, otherId)) {
        await this.releaseVerifiedHandoffTab(sessionId, otherId);
        continue;
      }
      const otherSafe = await isTabSafePostHandoff(
        this.api,
        otherId,
        this.settings.protectedDomains,
        (id) => this.supervisor.detachStrict(id),
        otherScope,
      );
      if (!this.pendingLoginHandoffTabs.has(otherId)) {
        continue;
      }
      if (otherSafe) {
        await this.releaseVerifiedHandoffTab(sessionId, otherId);
      }
    }
  }

  private async handleHandoffUserDone(sessionId: string, tabId: number): Promise<void> {
    const scope = this.pendingLoginHandoffTabs.get(tabId);
    if (scope === undefined) {
      this.send({
        type: "handoff_state",
        session_id: sessionId,
        tab_id: tabId,
        state: "user_done",
      });
      return;
    }
    const safe = await isTabSafePostHandoff(
      this.api,
      tabId,
      this.settings.protectedDomains,
      (id) => this.supervisor.detachStrict(id),
      scope,
    );
    if (!this.pendingLoginHandoffTabs.has(tabId)) {
      return;
    }
    if (!safe) {
      // Tab still carries a password input, opaque iframe, off-prefix URL, or loading state:
      // keep CDP blocked!
      this.handoffUserDoneWaitingSafe.add(tabId);
      await this.recheckSiblingPendingHandoffTabs(sessionId, tabId);
      return;
    }
    await this.releaseVerifiedHandoffTab(sessionId, tabId);
    await this.recheckSiblingPendingHandoffTabs(sessionId, tabId);
    this.finishUpdateWhenIdle();
  }

  private async sessionLogin(request: SessionLoginRequest): Promise<void> {
    try {
      await this.runSessionLogin(request);
    } finally {
      // Unconditionally drop any ephemeral host-resolved credential reference.
      request.credential = undefined;
    }
  }

  private async runSessionLogin(request: SessionLoginRequest): Promise<void> {
    this.requireEnabled();
    if (this.pendingUpdate !== undefined) {
      throw new ExtensionError("handoff_in_progress", "an extension update is waiting");
    }
    const { sessionId } = request.proof;
    if (this.borrowed.hasSession(sessionId) || this.personal.hasSession(sessionId)) {
      throw new ExtensionError(
        "unauthorized_caller",
        "authorized login is restricted to isolated agent tab-group sessions",
      );
    }
    await this.verifyOwnedGroupProof(request.proof);
    if (request.tabId !== undefined) {
      if (
        this.borrowed.hasTab(request.tabId) ||
        this.personal.sharedTabId === request.tabId ||
        !this.groups.owns(sessionId, request.tabId)
      ) {
        throw new ExtensionError(
          "unauthorized_caller",
          "tab does not belong to this isolated session",
        );
      }
    }
    if (this.blindLoginSessions.has(sessionId)) {
      throw new ExtensionError(
        "handoff_in_progress",
        "authorized login is already active for this session",
      );
    }

    // Validate request parameters fail-closed before arming tabs or navigating.
    const canonicalOrigin = parseAllowedOrigin(
      request.allowedOrigin,
      this.settings.protectedDomains,
    );
    const allowedAuthOrigins = parseAllowedAuthOrigins(
      request.allowedAuthOrigins,
      canonicalOrigin,
      this.settings.protectedDomains,
    );
    validateLoginUrl(
      request.loginUrl,
      canonicalOrigin,
      this.settings.protectedDomains,
      allowedAuthOrigins,
    );
    const normalizedAuthPrefix = normalizeAuthenticatedUrlPrefix(
      request.authenticatedUrlPrefix,
      canonicalOrigin,
      this.settings.protectedDomains,
    );
    if (request.accountHint !== undefined) {
      validateAccountHint(request.accountHint);
    }
    validateOwnerTabPurpose(request.purpose);
    validateRoutineConsentGrants(
      request.allowedRoutineConsents,
      canonicalOrigin,
      this.settings.protectedDomains,
      allowedAuthOrigins,
    );
    clampLoginTimeoutMs(request.timeoutMs);

    const handoffScope: PendingLoginHandoffScope = {
      sessionId,
      canonicalOrigin,
      normalizedAuthPrefix,
    };
    const priorPendingTabs = [...this.pendingLoginHandoffTabs.entries()]
      .filter(([, scope]) => scope.sessionId === sessionId)
      .map(([id]) => id);

    // Arm the full-lifecycle blind secret isolation barrier BEFORE creating/touching any tab!
    this.blindLoginSessions.add(sessionId);
    const abort = new AbortController();
    this.activeLogins.set(sessionId, abort);
    const spawnedTabs = new Set<number>();
    this.loginSpawnedTabs.set(sessionId, spawnedTabs);
    const shieldedTabs = new Set<number>();

    let targetTabId = request.tabId;
    let createdForLogin = false;

    const releaseBarrier = (): void => {
      if (this.activeLogins.get(sessionId) === abort) {
        this.activeLogins.delete(sessionId);
      }
      this.blindLoginSessions.delete(sessionId);
      this.loginSpawnedTabs.delete(sessionId);
      for (const id of shieldedTabs) {
        this.blindLoginTabs.delete(id);
      }
      for (const id of spawnedTabs) {
        this.blindLoginTabs.delete(id);
      }
    };

    try {
      // Purge all pre-existing agent SetupJournal init scripts, bindings, Fetch interception,
      // and debugger attachments on every open tab in this session before login_url can load.
      for (const existingTabId of this.groups.tabIds(sessionId)) {
        this.blindLoginTabs.add(existingTabId);
        shieldedTabs.add(existingTabId);
        await this.supervisor.isolateStrict(existingTabId);
      }

      if (targetTabId === undefined) {
        const created = await this.groups.createTab(sessionId, "about:blank");
        if (created.id === undefined) {
          throw new ExtensionError("browser_error", "Chrome returned a tab without an ID");
        }
        targetTabId = created.id;
        createdForLogin = true;
        this.blindLoginTabs.add(targetTabId);
        this.unannouncedBlindTabs.add(targetTabId);
        shieldedTabs.add(targetTabId);
        await this.waitForBlankCommit(targetTabId);
      } else {
        const existing = await this.call(this.api.tabs.get(targetTabId)).catch(() => undefined);
        if (
          existing !== undefined &&
          existing.status === "loading" &&
          (existing.url === "" || existing.url === "about:blank") &&
          existing.pendingUrl === "about:blank"
        ) {
          await this.waitForBlankCommit(targetTabId);
        }
      }

      const result = await runAuthorizedLogin(request, targetTabId, createdForLogin, {
        api: this.api,
        ownedTabIds: () => this.groups.tabIds(sessionId),
        ownsLiveTab: (tab) => this.groups.ownsLiveTab(sessionId, tab),
        protectedDomains: this.settings.protectedDomains,
        signal: abort.signal,
        detachStrict: (id) => this.supervisor.detachStrict(id),
        getSpawnedPopupTabs: () => [...spawnedTabs].filter((id) => this.groups.owns(sessionId, id)),
        closeTab: async (id) => {
          await this.supervisor.detachStrict(id).catch(() => undefined);
          await this.groups.closeTab(sessionId, id).catch(() => undefined);
          this.clearBlindLoginTabState(id);
        },
      });

      const { report } = result;
      if (abort.signal.aborted || !this.groups.owns(sessionId, report.tab_id)) {
        throw new ExtensionError("browser_unavailable", "login tab released");
      }
      if (report.outcome === "owner_handoff_required") {
        // Shield ALL auth-involved tabs (report.tab_id, targetTabId, and any remaining live
        // spawned popups) in pendingLoginHandoffTabs BEFORE clearing blindLoginTabs.
        const handoffProtectedTabs = new Set<number>([report.tab_id]);
        if (this.groups.owns(sessionId, targetTabId)) {
          handoffProtectedTabs.add(targetTabId);
        }
        for (const popupId of spawnedTabs) {
          if (this.groups.owns(sessionId, popupId)) {
            handoffProtectedTabs.add(popupId);
          }
        }
        for (const protectedTabId of handoffProtectedTabs) {
          this.pendingLoginHandoffTabs.set(protectedTabId, handoffScope);
          this.handoffUserDoneWaitingSafe.delete(protectedTabId);
        }
        releaseBarrier();
        const reason = report.handoff_reason ?? "login_rejected";
        await this.handoffs
          .request(sessionId, report.tab_id, result.handoffMessage ?? safeHandoffMessage(reason))
          .catch(logFailure);
        this.recordLoginAudit(report);
        this.send({
          type: "session_login_result",
          request_id: request.requestId,
          session_id: sessionId,
          report,
        });
      } else {
        // Verified safe post-auth release gate already passed and debugger is detached.
        this.pendingLoginHandoffTabs.delete(report.tab_id);
        this.handoffUserDoneWaitingSafe.delete(report.tab_id);
        this.stopped.delete(report.tab_id);
        await this.handoffs.clear(report.tab_id).catch(logFailure);

        const resolvedPriorTabs: number[] = [];
        const releasedUserDoneTabs = new Set<number>();
        const remainingSessionPending = [...this.pendingLoginHandoffTabs.entries()].filter(
          ([, otherScope]) => otherScope.sessionId === sessionId,
        );
        for (const [otherTabId, otherScope] of remainingSessionPending) {
          if (!this.groups.owns(sessionId, otherTabId)) {
            this.pendingLoginHandoffTabs.delete(otherTabId);
            this.handoffUserDoneWaitingSafe.delete(otherTabId);
            this.unannouncedBlindTabs.delete(otherTabId);
            releasedUserDoneTabs.add(otherTabId);
            continue;
          }
          const otherSafe = await isTabSafePostHandoff(
            this.api,
            otherTabId,
            this.settings.protectedDomains,
            (id) => this.supervisor.detachStrict(id),
            otherScope,
          );
          if (otherSafe) {
            this.pendingLoginHandoffTabs.delete(otherTabId);
            this.handoffUserDoneWaitingSafe.delete(otherTabId);
            await this.handoffs.clear(otherTabId).catch(logFailure);
            resolvedPriorTabs.push(otherTabId);
            releasedUserDoneTabs.add(otherTabId);
          }
        }
        for (const priorId of priorPendingTabs) {
          if (priorId !== report.tab_id && !this.pendingLoginHandoffTabs.has(priorId)) {
            releasedUserDoneTabs.add(priorId);
          }
        }

        releaseBarrier();
        const eventKind = this.unannouncedBlindTabs.delete(report.tab_id) ? "created" : "updated";
        await this.reportLiveTab(sessionId, eventKind, report.tab_id);
        for (const otherTabId of resolvedPriorTabs) {
          if (this.groups.owns(sessionId, otherTabId)) {
            const otherKind = this.unannouncedBlindTabs.delete(otherTabId) ? "created" : "updated";
            await this.reportLiveTab(sessionId, otherKind, otherTabId);
          }
        }
        await this.tabEvents;
        for (const doneTabId of releasedUserDoneTabs) {
          this.send({
            type: "handoff_state",
            session_id: sessionId,
            tab_id: doneTabId,
            state: "user_done",
          });
        }
        this.recordLoginAudit(report);
        this.send({
          type: "session_login_result",
          request_id: request.requestId,
          session_id: sessionId,
          report,
        });
      }
      this.finishUpdateWhenIdle();
      this.broadcast();
    } catch (error) {
      // Unexpected error, abort, protected domain, or disconnect mid-login:
      // NEVER expose an autofilled login page to raw agent CDP!
      const cleanupIds = new Set<number>(spawnedTabs);
      if (targetTabId !== undefined) {
        cleanupIds.add(targetTabId);
      }
      await Promise.allSettled([...cleanupIds].map((id) => this.supervisor.detachStrict(id)));
      for (const popupId of Array.from(spawnedTabs)) {
        await this.groups.closeTab(sessionId, popupId).catch(() => undefined);
        if (this.groups.owns(sessionId, popupId)) {
          this.pendingLoginHandoffTabs.set(popupId, handoffScope);
        }
      }
      if (targetTabId !== undefined && this.groups.owns(sessionId, targetTabId)) {
        const cleanupTabId = targetTabId;
        if (createdForLogin) {
          await this.groups.closeTab(sessionId, cleanupTabId).catch(() => undefined);
          if (this.groups.owns(sessionId, cleanupTabId)) {
            this.pendingLoginHandoffTabs.set(cleanupTabId, handoffScope);
          }
        } else {
          // A pin or move can already be visible before the ownership queue has drained.
          const live = await this.call(this.api.tabs.get(cleanupTabId)).catch(() => undefined);
          const updated =
            live !== undefined &&
            this.groups.ownsLiveTab(sessionId, live) &&
            (await this.api.tabs
              .update(cleanupTabId, { url: "about:blank" })
              .then(() => true)
              .catch(() => false));
          const committed = updated ? await this.waitForBlankCommit(cleanupTabId) : false;
          if (!committed && this.groups.owns(sessionId, cleanupTabId)) {
            await this.groups.closeTab(sessionId, cleanupTabId).catch(() => undefined);
            if (this.groups.owns(sessionId, cleanupTabId)) {
              this.pendingLoginHandoffTabs.set(cleanupTabId, handoffScope);
            }
          }
        }
      }
      releaseBarrier();
      this.finishUpdateWhenIdle();
      throw error;
    }
  }

  // CDP

  private answerCommand(command: CdpCommand): void {
    const reply = {
      type: "cdp_response" as const,
      id: command.id,
      session_id: command.sessionId,
      ...(command.cdpSessionId === undefined ? {} : { cdp_session_id: command.cdpSessionId }),
    };
    this.execute(command).then(
      (result) => {
        if (exceedsFrame(result)) {
          const error = { code: "frame_too_large", message: "CDP result exceeds 32 MiB" };
          this.send({ ...reply, error });
        } else {
          this.send({ ...reply, result });
        }
      },
      (error: unknown) => {
        this.send({ ...reply, error: ExtensionError.from(error).toWire() });
      },
    );
  }

  /** Runs synchronously up to `chrome.debugger` for a known tab, which keeps commands in order. */
  private async execute(command: CdpCommand): Promise<JsonObject> {
    this.requireEnabled();
    const { sessionId, tabId, cdpSessionId, method, params } = command;
    if (
      this.blindLoginSessions.has(sessionId) ||
      this.hasPendingLoginHandoffForSession(sessionId) ||
      (tabId !== null &&
        (this.blindLoginTabs.has(tabId) || this.pendingLoginHandoffTabs.has(tabId)))
    ) {
      throw new ExtensionError(
        "unauthorized_caller",
        "tab is protected by secret-isolated login barrier",
      );
    }
    if (tabId === null) {
      if (method !== "Target.createTarget" || this.borrowed.hasSession(sessionId)) {
        throw new ExtensionError("cookie_policy_blocked", `${method} needs a tab`);
      }
      const url = typeof params.url === "string" ? params.url : "about:blank";
      assertUrlAllowed(url, this.settings.protectedDomains);
      const tab = await this.groups.createTab(sessionId, url || "about:blank");
      return { tab: await this.describeTab(tab.id ?? -1, tab) };
    }
    this.requireAccess(sessionId, tabId);
    // Borrowed owner tabs are strictly detach-only: never call `chrome.tabs.remove`.
    if (method === "Target.closeTarget" || method === "Page.close") {
      if (this.borrowed.allows(sessionId, tabId)) {
        await this.borrowed.detachByTab(tabId, "close_requested");
        return { success: true };
      }
      await this.supervisor.detach(tabId);
      await this.handoffs.clear(tabId);
      return { success: await this.groups.closeTab(sessionId, tabId) };
    }
    this.requireDebuggable(tabId);
    if (!this.pageUrls.has(tabId)) {
      await this.describeTab(tabId);
      this.requireAccess(sessionId, tabId);
      this.requireDebuggable(tabId);
    }
    checkCdpAllowed(method, params, {
      tabUrl: this.pageUrls.get(tabId) ?? "",
      protectedDomains: this.settings.protectedDomains,
      isOwnTarget: (id) => this.isOwnTarget(tabId, id),
    });
    const borrowedLease = this.borrowed.byTab(tabId);
    if (borrowedLease !== undefined && method === "Page.navigate") {
      const destination = typeof params.url === "string" ? params.url : "";
      if (
        !matchesOwnerTabUrl(
          destination,
          borrowedLease.allowedOrigin,
          undefined,
          this.settings.protectedDomains,
        )
      ) {
        throw new ExtensionError("unauthorized_caller", "navigation outside allowed origin");
      }
    }
    if (borrowedLease !== undefined && method === "Network.loadNetworkResource") {
      throw new ExtensionError(
        "unauthorized_caller",
        "Network.loadNetworkResource is disabled on borrowed owner tabs",
      );
    }
    if (
      borrowedLease !== undefined &&
      method === "Fetch.continueRequest" &&
      params.url !== undefined &&
      params.url !== null
    ) {
      throw new ExtensionError(
        "unauthorized_caller",
        "Fetch.continueRequest url override is disabled on borrowed owner tabs",
      );
    }
    if (cdpSessionId !== undefined) {
      const child = this.children.get(cdpSessionId);
      if (child?.tabId !== tabId || child.blocked) {
        throw new ExtensionError("unauthorized_caller", "unknown or blocked child session");
      }
    }
    if (method === "Page.navigateToHistoryEntry") {
      await this.checkHistoryEntry(tabId, params.entryId);
      this.requireAccess(sessionId, tabId);
      this.requireDebuggable(tabId);
    }
    return this.supervisor.send(tabId, cdpSessionId, method, params);
  }

  private requireAccess(sessionId: string, tabId: number): void {
    if (
      !this.groups.owns(sessionId, tabId) &&
      !this.personal.allows(sessionId, tabId) &&
      !this.borrowed.allows(sessionId, tabId)
    ) {
      throw new ExtensionError("unauthorized_caller", "tab does not belong to this session");
    }
  }

  private mayReattachTab(tabId: number): boolean {
    if (
      !this.enabled ||
      this.sessionOf(tabId) === undefined ||
      this.stopped.has(tabId) ||
      this.isBlindProtected(this.sessionOf(tabId), tabId)
    ) {
      return false;
    }
    const lease = this.borrowed.byTab(tabId);
    if (lease !== undefined) {
      if (this.borrowed.isPendingDetach(tabId)) {
        return false;
      }
      const currentUrl = this.pageUrls.get(tabId) ?? "";
      if (
        currentUrl !== "" &&
        !matchesOwnerTabUrl(
          currentUrl,
          lease.allowedOrigin,
          undefined,
          this.settings.protectedDomains,
        )
      ) {
        return false;
      }
    }
    return true;
  }

  /** Sending a command attaches the debugger again, so this also guards isolated tabs. */
  private requireDebuggable(tabId: number): void {
    if (this.isolated.has(tabId)) {
      throw new ExtensionError("protected_domain", "the tab is leaving a protected page");
    }
    if (this.stopped.has(tabId)) {
      throw new ExtensionError("browser_unavailable", "debugging of this tab was stopped");
    }
  }

  private async checkHistoryEntry(tabId: number, entryId: unknown): Promise<void> {
    const history = await this.supervisor.send(tabId, undefined, "Page.getNavigationHistory", {});
    const entries = Array.isArray(history.entries) ? history.entries.filter(isObject) : [];
    const url = entries.find((entry) => entry.id === entryId)?.url;
    if (typeof url !== "string") {
      throw new ExtensionError("cdp_error", "no such history entry");
    }
    assertUrlAllowed(url, this.settings.protectedDomains);
    const lease = this.borrowed.byTab(tabId);
    if (
      lease !== undefined &&
      !matchesOwnerTabUrl(url, lease.allowedOrigin, undefined, this.settings.protectedDomains)
    ) {
      throw new ExtensionError("unauthorized_caller", "navigation outside allowed origin");
    }
  }

  private isOwnTarget(tabId: number, id: string): boolean {
    if (this.targetIds.get(tabId) === id) {
      return true;
    }
    const visible = [...this.children].filter(
      ([, child]) => child.tabId === tabId && !child.blocked,
    );
    return visible.some(([sessionId, child]) => sessionId === id || child.targetId === id);
  }

  private isHidden(url: string): boolean {
    return isRestrictedUrl(url) || isUrlProtected(url, this.settings.protectedDomains);
  }

  private debuggerEvent(source: Debuggee, method: string, params: JsonObject): void {
    const { tabId, sessionId: childId } = source;
    const sessionId = tabId === undefined ? undefined : this.sessionOf(tabId);
    if (tabId === undefined || sessionId === undefined || !this.enabled) {
      return;
    }
    if (this.isBlindProtected(sessionId, tabId)) {
      return;
    }
    // Events that were already on their way when the debugger was detached.
    if (this.isolated.has(tabId)) {
      return;
    }
    const child = childId === undefined ? undefined : this.children.get(childId);
    if (childId !== undefined && (child === undefined || child.blocked)) {
      return;
    }
    const borrowedLease = this.borrowed.byTab(tabId);
    if (borrowedLease !== undefined && this.borrowed.isPendingDetach(tabId)) {
      if (method === "Fetch.requestPaused" || method === "Fetch.authRequired") {
        const { requestId } = params;
        if (requestId !== undefined) {
          const answer =
            method === "Fetch.authRequired"
              ? this.api.debugger.sendCommand(source, "Fetch.continueWithAuth", {
                  requestId,
                  authChallengeResponse: { response: "Default" },
                })
              : this.api.debugger.sendCommand(source, "Fetch.continueRequest", { requestId });
          answer.catch(() => undefined);
        }
      }
      return;
    }
    // On borrowed owner tabs, let `passRequest` handle paused requests first so an off-origin
    // Document redirect purges planted scripts BEFORE continuing the owner's request and detaching.
    if (
      borrowedLease !== undefined &&
      (method === "Fetch.requestPaused" || method === "Fetch.authRequired") &&
      this.passRequest(source, method, params)
    ) {
      return;
    }
    const navigation = frameNavigation(method, params);
    if (navigation !== undefined && this.navigationAnnounced(source, tabId, navigation)) {
      return;
    }
    if (this.passRequest(source, method, params)) {
      return;
    }
    if (
      borrowedLease !== undefined &&
      method === "Runtime.executionContextCreated" &&
      isObject(params.context) &&
      typeof params.context.origin === "string" &&
      params.context.origin !== "" &&
      !matchesOwnerTabUrl(
        params.context.origin,
        borrowedLease.allowedOrigin,
        undefined,
        this.settings.protectedDomains,
      )
    ) {
      return;
    }
    if (method === "Target.attachedToTarget" && !this.childAttached(source, params)) {
      return;
    }
    if (method === "Target.detachedFromTarget") {
      const ended = String(params.sessionId);
      const known = this.children.get(ended);
      this.children.delete(ended);
      this.supervisor.forgetChild(tabId, ended);
      if (known === undefined || known.blocked) {
        return;
      }
    }
    if (this.isHidden(this.pageUrls.get(tabId) ?? "") || exceedsFrame(params)) {
      return;
    }
    this.send({
      type: "cdp_event",
      session_id: sessionId,
      tab_id: tabId,
      ...(childId === undefined ? {} : { cdp_session_id: childId }),
      method,
      params,
    });
  }

  /** Records a child session. Returns false when it shows a page the agent must not see. */
  private childAttached(parent: Debuggee, params: JsonObject): boolean {
    const { sessionId, targetInfo } = params;
    if (parent.tabId === undefined || typeof sessionId !== "string" || !isObject(targetInfo)) {
      return false;
    }
    const url = String(targetInfo.url ?? "");
    const borrowedLease = this.borrowed.byTab(parent.tabId);
    const outsideBorrowed =
      borrowedLease !== undefined &&
      !matchesOwnerTabUrl(
        url,
        borrowedLease.allowedOrigin,
        undefined,
        this.settings.protectedDomains,
      );
    if (
      borrowedLease !== undefined &&
      outsideBorrowed &&
      isSameSite(urlHost(url), urlHost(borrowedLease.allowedOrigin))
    ) {
      this.supervisor.isolateChild(parent.tabId, sessionId, parent.sessionId);
      this.detachBorrowedSync(
        borrowedLease,
        this.isHidden(url) ? "protected_domain" : "origin_changed",
      );
      return false;
    }
    // A frame can attach before its URL is known. Its target has the ID of the frame.
    const hidden =
      this.isHidden(url) ||
      outsideBorrowed ||
      this.hiddenFrames.get(parent.tabId)?.has(String(targetInfo.targetId)) === true;
    this.children.set(sessionId, {
      tabId: parent.tabId,
      targetId: String(targetInfo.targetId),
      parentId: parent.sessionId,
      host: urlHost(url),
      blocked: hidden,
    });
    if (hidden) {
      this.supervisor.isolateChild(parent.tabId, sessionId, parent.sessionId);
    }
    return !hidden;
  }

  private markHidden(tabId: number, frameId: string): void {
    const frames = this.hiddenFrames.get(tabId) ?? new Set<string>();
    this.hiddenFrames.set(tabId, frames.add(frameId));
  }

  /** End access to a child target that the agent already knows, and to everything below it. */
  private hideChild(sessionId: string, child: ChildTarget): void {
    if (child.blocked) {
      return;
    }
    child.blocked = true;
    for (const [nestedId, nested] of this.children) {
      if (nested.parentId === sessionId) {
        this.hideChild(nestedId, nested);
      }
    }
    const { tabId, targetId, parentId } = child;
    // Chrome attaches the frame again right away, still under the URL that it is leaving.
    this.markHidden(tabId, targetId);
    this.supervisor.isolateChild(tabId, sessionId, parentId);
    const owner = this.sessionOf(tabId);
    if (owner !== undefined) {
      this.send({
        type: "cdp_event",
        session_id: owner,
        tab_id: tabId,
        ...(parentId === undefined ? {} : { cdp_session_id: parentId }),
        method: "Target.detachedFromTarget",
        params: { sessionId, targetId },
      });
    }
  }

  // Protected pages

  /** `webNavigation` reports the start of every navigation, before a document exists. */
  private frameNavigates(tabId: number, frameId: number, url: string): void {
    if (
      this.blindLoginTabs.has(tabId) ||
      this.blindLoginSessions.has(this.sessionOf(tabId) ?? "")
    ) {
      return;
    }
    const lease = this.borrowed.byTab(tabId);
    if (lease !== undefined) {
      if (frameId === 0) {
        if (this.isHidden(url)) {
          this.detachBorrowedSync(lease, "protected_domain");
          return;
        }
        if (
          !matchesOwnerTabUrl(url, lease.allowedOrigin, undefined, this.settings.protectedDomains)
        ) {
          this.detachBorrowedSync(lease, "origin_changed");
          return;
        }
      } else if (this.isHidden(url)) {
        if (isSameSite(urlHost(url), urlHost(lease.allowedOrigin))) {
          this.detachBorrowedSync(lease, "protected_domain");
          return;
        }
        this.hideSubframe(tabId, url, this.frameHosts.get(tabId)?.get(frameId) ?? "");
        return;
      } else if (
        url !== "" &&
        !matchesOwnerTabUrl(url, lease.allowedOrigin, undefined, this.settings.protectedDomains)
      ) {
        if (isSameSite(urlHost(url), urlHost(lease.allowedOrigin))) {
          this.detachBorrowedSync(lease, "origin_changed");
          return;
        }
        this.hideBorrowedSubframe(tabId, url, this.frameHosts.get(tabId)?.get(frameId) ?? "");
        return;
      }
    }
    if (!this.isHidden(url)) {
      return;
    }
    if (frameId === 0) {
      this.isolate(tabId);
    } else {
      this.hideSubframe(tabId, url, this.frameHosts.get(tabId)?.get(frameId) ?? "");
    }
  }

  private frameCommitted(tabId: number, frameId: number, url: string): void {
    if (this.sessionOf(tabId) === undefined) {
      return;
    }
    if (frameId === 0) {
      this.frameHosts.delete(tabId);
      this.hiddenFrames.delete(tabId);
      if (this.pageUrls.has(tabId)) {
        this.pageUrls.set(tabId, url);
      }
    }
    // Catches server redirects, whose destination was unknown when the navigation started.
    this.frameNavigates(tabId, frameId, url);
    const hosts = this.frameHosts.get(tabId) ?? new Map<number, string>();
    this.frameHosts.set(tabId, hosts.set(frameId, urlHost(url)));
    if (frameId === 0 && !this.isHidden(url)) {
      this.endIsolation(tabId, url);
    }
  }

  /** Act on a navigation seen by the debugger. Returns true when the agent must not see it. */
  private navigationAnnounced(
    source: Debuggee,
    tabId: number,
    { frameId, url, parentId, committed }: FrameNavigation,
  ): boolean {
    const { sessionId } = source;
    const child = sessionId === undefined ? undefined : this.children.get(sessionId);
    // The main frame has the ID of its target. Without a known ID, assume the stricter case.
    const isRoot =
      child === undefined && committed
        ? parentId === undefined
        : frameId === (child?.targetId ?? this.targetIds.get(tabId) ?? frameId);
    if (committed && isRoot) {
      if (child === undefined) {
        this.pageUrls.set(tabId, url);
      } else {
        child.host = urlHost(url);
      }
    }
    const lease = this.borrowed.byTab(tabId);
    if (lease !== undefined) {
      if (isRoot && child === undefined) {
        if (this.isHidden(url)) {
          this.detachBorrowedSync(lease, "protected_domain");
          return true;
        }
        if (
          url !== "" &&
          !matchesOwnerTabUrl(url, lease.allowedOrigin, undefined, this.settings.protectedDomains)
        ) {
          this.detachBorrowedSync(lease, "origin_changed");
          return true;
        }
      } else if (child !== undefined && sessionId !== undefined) {
        if (
          this.isHidden(url) ||
          (url !== "" &&
            !matchesOwnerTabUrl(
              url,
              lease.allowedOrigin,
              undefined,
              this.settings.protectedDomains,
            ))
        ) {
          this.markHidden(tabId, String(frameId));
          if (isSameSite(urlHost(url), urlHost(lease.allowedOrigin))) {
            this.detachBorrowedSync(
              lease,
              this.isHidden(url) ? "protected_domain" : "origin_changed",
            );
            return true;
          }
          this.hideChild(sessionId, child);
          return true;
        }
      } else if (
        !isRoot &&
        child === undefined &&
        url !== "" &&
        !matchesOwnerTabUrl(url, lease.allowedOrigin, undefined, this.settings.protectedDomains)
      ) {
        this.markHidden(tabId, String(frameId));
        if (isSameSite(urlHost(url), urlHost(lease.allowedOrigin))) {
          this.detachBorrowedSync(
            lease,
            this.isHidden(url) ? "protected_domain" : "origin_changed",
          );
          return true;
        }
        if (this.isHidden(url)) {
          if (!committed) {
            this.hideSubframe(tabId, url, "");
          } else {
            this.isolate(tabId);
          }
          return this.sessionOf(tabId) === undefined || this.isolated.has(tabId);
        }
        this.hideBorrowedSubframe(tabId, url, "");
        return true;
      }
    }
    if (!this.isHidden(url)) {
      this.hiddenFrames.get(tabId)?.delete(String(frameId));
      return false;
    }
    this.markHidden(tabId, String(frameId));
    // A subframe that commits inside a target shares its process, and with it every script.
    if (!isRoot && !committed) {
      this.hideSubframe(tabId, url, "");
    } else if (sessionId === undefined || child === undefined) {
      this.isolate(tabId);
    } else {
      this.hideChild(sessionId, child);
    }
    return (
      this.sessionOf(tabId) === undefined || this.isolated.has(tabId) || child?.blocked === true
    );
  }

  /**
   * A subframe is heading for a protected page. Site isolation gives it a process of its own, out
   * of reach for scripts of the page, unless both belong to one site: then the whole tab has to go.
   */
  private hideSubframe(tabId: number, url: string, previousHost: string): void {
    const host = urlHost(url);
    if (isSameSite(host, urlHost(this.pageUrls.get(tabId) ?? ""))) {
      this.isolate(tabId);
      return;
    }
    for (const [sessionId, child] of this.children) {
      // The frame IDs of `webNavigation` and CDP differ, so the target is found by its host.
      const isFrame = previousHost !== "" && (child.host === previousHost || child.host === "");
      if (child.tabId === tabId && (isFrame || isSameSite(host, child.host))) {
        this.hideChild(sessionId, child);
      }
    }
  }

  /**
   * Hide child targets matching an off-origin subframe on a borrowed tab without detaching or
   * disrupting the main allowed-origin page.
   */
  private hideBorrowedSubframe(tabId: number, url: string, previousHost: string): void {
    const host = urlHost(url);
    for (const [sessionId, child] of this.children) {
      const isFrame = previousHost !== "" && (child.host === previousHost || child.host === "");
      if (child.tabId === tabId && (isFrame || isSameSite(host, child.host))) {
        this.hideChild(sessionId, child);
      }
    }
  }

  /**
   * Let requests go on that the agent must not answer or alter: those to a protected page, those
   * leaving a borrowed owner tab's allowed origin, and those that only the guard paused.
   */
  private passRequest(source: Debuggee, method: string, params: JsonObject): boolean {
    const { request, requestId } = params;
    const isAuth = method === "Fetch.authRequired";
    if ((!isAuth && method !== "Fetch.requestPaused") || !isObject(request)) {
      return false;
    }
    const tabId = source.tabId ?? -1;
    const url = typeof request.url === "string" ? request.url : "";
    const lease = this.borrowed.byTab(tabId);
    if (lease !== undefined) {
      const outsideOrigin =
        this.isHidden(url) ||
        !matchesOwnerTabUrl(url, lease.allowedOrigin, undefined, this.settings.protectedDomains);
      if (outsideOrigin) {
        if (method === "Fetch.requestPaused") {
          const isDocument =
            params.resourceType === "Document" ||
            (params.resourceType === undefined && params.redirectedRequestId !== undefined);
          if (isDocument) {
            const child =
              source.sessionId === undefined ? undefined : this.children.get(source.sessionId);
            const frameId = params.frameId;
            const mainFrameId = this.targetIds.get(tabId);
            const isRoot =
              child === undefined &&
              (frameId === undefined || mainFrameId === undefined || frameId === mainFrameId);
            const detachReason = this.isHidden(url) ? "protected_domain" : "origin_changed";
            if (isRoot) {
              // 1. Purge planted scripts & bindings in the current tick BEFORE continuing the request.
              this.supervisor.purgePlanted(tabId);
              // 2. Continue the owner's paused request cleanly so the tab finishes navigating.
              if (requestId !== undefined) {
                this.api.debugger
                  .sendCommand(source, "Fetch.continueRequest", { requestId })
                  .catch(() => undefined);
              }
              // 3. Disable Fetch, detach debugger, and end the borrowed lease.
              this.detachBorrowedSync(lease, detachReason);
              return true;
            }
            const sameSite = isSameSite(urlHost(url), urlHost(lease.allowedOrigin));
            if (sameSite) {
              if (typeof frameId === "string") {
                this.markHidden(tabId, frameId);
              }
              this.supervisor.purgePlanted(tabId);
              if (requestId !== undefined) {
                this.api.debugger
                  .sendCommand(source, "Fetch.continueRequest", { requestId })
                  .catch(() => undefined);
              }
              this.detachBorrowedSync(lease, detachReason);
              return true;
            }
            if (child !== undefined && source.sessionId !== undefined) {
              this.supervisor.purgeChildPlanted(tabId, source.sessionId);
              if (requestId !== undefined) {
                this.api.debugger
                  .sendCommand(source, "Fetch.continueRequest", { requestId })
                  .catch(() => undefined);
              }
              this.hideChild(source.sessionId, child);
              return true;
            }
            // Cross-site subframe Document request on the main target: mark frame hidden, continue
            // cleanly for the owner, and isolate matching child targets without detaching main tab.
            if (typeof frameId === "string") {
              this.markHidden(tabId, frameId);
            }
            if (requestId !== undefined) {
              this.api.debugger
                .sendCommand(source, "Fetch.continueRequest", { requestId })
                .catch(() => undefined);
            }
            this.hideBorrowedSubframe(tabId, url, "");
            return true;
          }
        }
        // Any other paused request or auth challenge outside `allowedOrigin` on a borrowed tab
        // (XHR, Fetch, Script, Image, Stylesheet, etc.): continue cleanly without agent delivery.
        if (requestId !== undefined) {
          const answer = isAuth
            ? this.api.debugger.sendCommand(source, "Fetch.continueWithAuth", {
                requestId,
                authChallengeResponse: { response: "Default" },
              })
            : this.api.debugger.sendCommand(source, "Fetch.continueRequest", { requestId });
          answer.catch(() => undefined);
        }
        return true;
      }
    }
    const isAgents = isAuth || this.supervisor.wantsRequest(tabId, source.sessionId, params);
    if (isAgents && !this.isHidden(url)) {
      return false;
    }
    const answer = isAuth
      ? this.api.debugger.sendCommand(source, "Fetch.continueWithAuth", {
          requestId,
          authChallengeResponse: { response: "Default" },
        })
      : this.api.debugger.sendCommand(source, "Fetch.continueRequest", { requestId });
    answer.catch(() => undefined);
    return true;
  }

  /** Tabs may already show a page that has just become protected. */
  private protectPages(): void {
    this.supervisor.protect(this.settings.protectedDomains);
    for (const [tabId, url] of this.pageUrls) {
      this.isolateIfHidden(tabId, url);
    }
  }

  private isolateIfHidden(tabId: number, ...urls: (string | undefined)[]): void {
    if (
      this.blindLoginTabs.has(tabId) ||
      this.blindLoginSessions.has(this.sessionOf(tabId) ?? "")
    ) {
      return;
    }
    if (!this.isolated.has(tabId) && urls.some((url) => url !== undefined && this.isHidden(url))) {
      this.isolate(tabId);
    }
  }

  /**
   * Keep a protected page out of reach. Scripts, bindings, and interceptions that the agent planted
   * are removed, the debugger is detached, and an agent tab turns back to a blank page. A tab that
   * the owner shared is only withdrawn: where it navigates is the owner's business.
   */
  private isolate(tabId: number): void {
    const sessionId = this.groups.sessionOf(tabId);
    if (sessionId === undefined) {
      const lease = this.borrowed.byTab(tabId);
      if (lease !== undefined) {
        this.detachBorrowedSync(lease, "protected_domain");
        return;
      }
      if (this.personal.sharedTabId === tabId) {
        this.supervisor.isolate(tabId).catch(logFailure);
        this.personal
          .revoke()
          .then(() => {
            this.broadcast();
          })
          .catch(logFailure);
      }
      return;
    }
    const known = this.isolated.has(tabId);
    this.pendingPopups.delete(tabId);
    this.isolated.add(tabId);
    this.forgetChildren(tabId);
    this.supervisor.isolate(tabId).catch(logFailure);
    this.api.tabs
      .update(tabId, { url: "about:blank" })
      // A tab that cannot be led away must not stay.
      .catch(() => this.groups.closeTab(sessionId, tabId))
      .catch(logFailure);
    if (!known) {
      // Fails the commands that wait for this page. Its return is announced as a new page.
      this.reportRemoved(sessionId, tabId);
    }
  }

  private endIsolation(tabId: number, url: string): void {
    const sessionId = this.groups.sessionOf(tabId);
    const wasIsolated = this.isolated.delete(tabId);
    if (wasIsolated && sessionId !== undefined && this.groups.owns(sessionId, tabId)) {
      this.pageUrls.set(tabId, url);
      void this.reportLiveTab(sessionId, "created", tabId);
    }
  }

  private forgetChildren(tabId: number): void {
    for (const [sessionId, child] of this.children) {
      if (child.tabId === tabId) {
        this.children.delete(sessionId);
      }
    }
  }

  /**
   * Immediately sever debugger access to a borrowed owner tab in the current tick without ever
   * navigating or closing the user's tab. Requires strict detach confirmation before finalizing.
   */
  private detachBorrowedSync(lease: BorrowedOwnerTab, reason: string): void {
    this.stopped.add(lease.tabId);
    const isolation = this.isolateBorrowedStrict(lease.tabId);
    // Avoid unhandled rejection if the lease ends before `detach` awaits `isolation`.
    isolation.catch(() => undefined);
    this.borrowed.detach(lease.leaseId, reason, undefined, () => isolation).catch(logFailure);
  }

  private debuggerLost(tabId: number, reason: string): void {
    const sessionId = this.sessionOf(tabId);
    if (sessionId === undefined) {
      return;
    }
    if (this.blindLoginTabs.has(tabId) || this.blindLoginSessions.has(sessionId)) {
      return;
    }
    this.stopped.add(tabId);
    this.send({
      type: "cdp_event",
      session_id: sessionId,
      tab_id: tabId,
      method: "Inspector.detached",
      params: { reason },
    });
    if (this.borrowed.hasTab(tabId)) {
      this.borrowed.confirmDetachedByTab(tabId, reason).catch(logFailure);
      return;
    }
    if (this.personal.sharedTabId === tabId) {
      this.personal
        .revoke()
        .then(() => {
          this.broadcast();
        })
        .catch(logFailure);
    }
  }

  // Tabs

  private sessionOf(tabId: number): string | undefined {
    return (
      this.groups.sessionOf(tabId) ??
      this.personal.sessionOf(tabId) ??
      this.borrowed.sessionOf(tabId)
    );
  }

  private async describeTab(tabId: number, known?: ChromeTab): Promise<TabInfo> {
    const tab = known ?? (await this.call(this.api.tabs.get(tabId)));
    const url = tab.url || tab.pendingUrl || "about:blank";
    this.pageUrls.set(tabId, url);
    let targetId = this.targetIds.get(tabId);
    if (targetId === undefined) {
      const targets = await this.call(this.api.debugger.getTargets());
      targetId = targets.find((target) => target.tabId === tabId)?.id ?? "";
      if (targetId !== "" && this.sessionOf(tabId) !== undefined) {
        this.targetIds.set(tabId, targetId);
      }
    }
    const hidden = this.isHidden(url) || this.isolated.has(tabId);
    return {
      tab_id: tabId,
      target_id: targetId,
      url: hidden ? "" : url,
      title: hidden ? "" : (tab.title ?? ""),
    };
  }

  /** Recheck both endpoints after debugger lookup. A missing opener never grants ownership. */
  private async describePopup(
    sessionId: string,
    tabId: number,
    source: PopupSource,
  ): Promise<TabInfo | undefined> {
    if (!source.childCurrent()) return undefined;
    const targets = await this.call(this.api.debugger.getTargets());
    const [child, opener] = await Promise.all([
      this.call(this.api.tabs.get(tabId)),
      this.call(this.api.tabs.get(source.tabId)).catch(() => undefined),
    ]);
    const visible = (tab: ChromeTab) =>
      this.groups.ownsLiveTab(sessionId, tab) &&
      !this.isolated.has(tab.id ?? -1) &&
      !this.isHidden(tab.url ?? "") &&
      !this.isHidden(tab.pendingUrl ?? "");
    if (this.pendingPopups.get(tabId) !== source || !source.childCurrent() || !visible(child))
      return undefined;
    const target = (id: number) => {
      const matches = targets.filter((item) => item.tabId === id);
      return matches.length === 1 ? (matches[0]?.id ?? "") : "";
    };
    const targetId = target(tabId);
    const openerId = target(source.tabId);
    const url = child.url || child.pendingUrl || "about:blank";
    this.pageUrls.set(tabId, url);
    if (targetId) this.targetIds.set(tabId, targetId);
    const info: TabInfo = { tab_id: tabId, target_id: targetId, url, title: child.title ?? "" };
    if (
      opener !== undefined &&
      source.openerCurrent() &&
      visible(opener) &&
      // webNavigation identifies the initiating page even when a background click gives
      // the new tab a different tab-strip opener. Never follow that other tab's ID.
      (source.signal === "navigation" || child.openerTabId === source.tabId) &&
      targetId !== "" &&
      openerId !== "" &&
      openerId !== targetId &&
      this.targetIds.get(source.tabId) === openerId
    ) {
      info.opener_target_id = openerId;
    }
    return info;
  }

  /** Tab events wait for target IDs, so a queue keeps them in the order Chrome reported them. */
  private reportTab(
    sessionId: string,
    event: "created" | "updated",
    tab: ChromeTab,
    source?: PopupSource,
  ): void {
    const tabId = tab.id ?? -1;
    const port = this.port;
    if (event === "updated" && this.groups.isAdopting(tabId)) return;
    if (
      this.blindLoginSessions.has(sessionId) ||
      this.blindLoginTabs.has(tabId) ||
      this.pendingLoginHandoffTabs.has(tabId)
    ) {
      return;
    }
    if (source !== undefined) this.pendingPopups.set(tabId, source);
    this.tabEvents = this.tabEvents
      .then(async () => {
        if (
          this.blindLoginSessions.has(sessionId) ||
          this.blindLoginTabs.has(tabId) ||
          this.pendingLoginHandoffTabs.has(tabId)
        ) {
          return;
        }
        const info =
          source === undefined
            ? await this.describeTab(tabId, tab)
            : await this.describePopup(sessionId, tabId, source);
        if (
          info === undefined ||
          (source !== undefined &&
            (port !== this.port ||
              !source.childCurrent() ||
              this.pendingPopups.get(tabId) !== source ||
              this.blindLoginSessions.has(sessionId) ||
              this.blindLoginTabs.has(tabId) ||
              this.pendingLoginHandoffTabs.has(tabId)))
        ) {
          return;
        }
        if (
          source !== undefined &&
          (!source.openerCurrent() ||
            this.isolated.has(source.tabId) ||
            this.isBlindProtected(sessionId, source.tabId))
        ) {
          delete info.opener_target_id;
        }
        // For the host an isolated tab is closed until its return is announced.
        if (this.isolated.has(info.tab_id)) {
          return;
        }
        this.send({ type: "tab_event", session_id: sessionId, event, tab: info });
      })
      .finally(() => {
        if (source !== undefined && this.pendingPopups.get(tabId) === source) {
          this.pendingPopups.delete(tabId);
        }
      })
      .catch(logFailure);
  }

  private async reportLiveTab(
    sessionId: string,
    event: "created" | "updated",
    tabId: number,
  ): Promise<void> {
    try {
      this.reportTab(sessionId, event, await this.call(this.api.tabs.get(tabId)));
    } catch (error) {
      logFailure(error);
    }
  }

  private tabReleased(sessionId: string, tabId: number): void {
    this.clearBlindLoginTabState(tabId);
    this.supervisor.detach(tabId).catch(logFailure);
    this.reportRemoved(sessionId, tabId);
    this.forgetTab(tabId);
    this.syncActionBadge().catch(logFailure);
  }

  private reportRemoved(sessionId: string, tabId: number): void {
    if (this.blindLoginSessions.has(sessionId) || this.blindLoginTabs.has(tabId)) {
      return;
    }
    const tab = { tab_id: tabId, target_id: this.targetIds.get(tabId) ?? "", url: "", title: "" };
    this.tabEvents = this.tabEvents.then(() => {
      if (this.blindLoginSessions.has(sessionId) || this.blindLoginTabs.has(tabId)) {
        return;
      }
      this.send({ type: "tab_event", session_id: sessionId, event: "removed", tab });
    });
  }

  private forgetTab(tabId: number): void {
    this.pendingPopups.delete(tabId);
    this.pageUrls.delete(tabId);
    this.targetIds.delete(tabId);
    this.stopped.delete(tabId);
    this.isolated.delete(tabId);
    this.frameHosts.delete(tabId);
    this.hiddenFrames.delete(tabId);
    this.forgetChildren(tabId);
  }

  private async tabUpdated(
    tabId: number,
    change: {
      url?: string;
      title?: string;
      groupId?: number;
      status?: string;
      readonly pinned?: boolean;
    },
    tab: ChromeTab,
  ): Promise<void> {
    if (change.pinned === true) {
      const hadBacklog = this.groups.hasCleanupBacklog();
      await this.groups.tabPinned(tabId);
      if (hadBacklog && !this.groups.hasCleanupBacklog()) {
        await this.clearCleanupRetryAlarm();
      }
      this.syncActionBadge().catch(logFailure);
    } else if (change.groupId !== undefined) {
      const hadBacklog = this.groups.hasCleanupBacklog();
      await this.groups.regrouped(tabId);
      if (hadBacklog && !this.groups.hasCleanupBacklog()) {
        await this.clearCleanupRetryAlarm();
      }
      this.syncActionBadge().catch(logFailure);
    }
    if (change.url !== undefined) {
      const lease = this.borrowed.byTab(tabId);
      if (lease !== undefined) {
        if (this.isHidden(change.url)) {
          await this.borrowed.detach(lease.leaseId, "protected_domain");
          return;
        }
        if (
          !matchesOwnerTabUrl(
            change.url,
            lease.allowedOrigin,
            undefined,
            this.settings.protectedDomains,
          )
        ) {
          await this.borrowed.detach(lease.leaseId, "origin_changed");
          return;
        }
      }
    }
    this.isolateIfHidden(tabId, change.url);
    const sessionId = this.sessionOf(tabId);
    if (
      sessionId !== undefined &&
      (change.url !== undefined || change.status === "complete") &&
      this.handoffUserDoneWaitingSafe.has(tabId) &&
      this.pendingLoginHandoffTabs.has(tabId) &&
      !this.blindLoginTabs.has(tabId)
    ) {
      await this.handleHandoffUserDone(sessionId, tabId);
    }
    if (sessionId !== undefined && (change.url !== undefined || change.title !== undefined)) {
      this.reportTab(sessionId, "updated", tab);
    }
    if (this.personal.sharedTabId === tabId && change.status !== undefined) {
      await this.personal.showIndicator(tabId);
    }
    if (
      this.borrowed.hasTab(tabId) &&
      !this.borrowed.isPendingDetach(tabId) &&
      change.status !== undefined
    ) {
      await this.borrowed.showIndicator(tabId);
    }
  }

  private async revokeIfProtected(): Promise<void> {
    const tabId = this.personal.sharedTabId;
    if (tabId !== undefined) {
      const tab = await this.call(this.api.tabs.get(tabId));
      if (this.isHidden(tab.url ?? "")) {
        await this.personal.revoke();
      }
    }
    for (const lease of this.borrowed.activeLeases()) {
      let tab: ChromeTab | undefined;
      let confirmedAbsent = false;
      try {
        tab = await this.call(this.api.tabs.get(lease.tabId));
      } catch (error) {
        confirmedAbsent = isAlreadyDetachedError(error);
      }
      if (confirmedAbsent) {
        await this.borrowed.detachByTab(lease.tabId, "tab_closed", true).catch(logFailure);
      } else if (tab === undefined) {
        await this.borrowed.detach(lease.leaseId, "browser_unavailable").catch(logFailure);
      } else if (this.isHidden(tab.url ?? "")) {
        await this.borrowed.detach(lease.leaseId, "protected_domain").catch(logFailure);
      } else if (
        !matchesOwnerTabUrl(
          tab.url ?? "",
          lease.allowedOrigin,
          undefined,
          this.settings.protectedDomains,
        )
      ) {
        await this.borrowed.detach(lease.leaseId, "origin_changed").catch(logFailure);
      }
    }
  }

  /** Sessions a tab can be shared with. Those without tabs of their own come first. */
  private get sessions(): SessionTitle[] {
    return [...this.personal.titles, ...this.groups.titles];
  }

  private async shareTab(tab: ChromeTab, requested?: string): Promise<void> {
    this.requireEnabled();
    const { sessions } = this;
    const [only] = sessions;
    const sessionId = requested ?? only?.id;
    // Never guess which agent may see a personal page.
    if (requested === undefined && sessions.length > 1) {
      throw new ExtensionError("choose_session", "several sessions are open");
    }
    if (requested !== undefined && !sessions.some(({ id }) => id === requested)) {
      throw new ExtensionError("invalid_configuration", "that session has ended");
    }
    if (
      tab.id === undefined ||
      this.groups.sessionOf(tab.id) !== undefined ||
      this.borrowed.hasTab(tab.id)
    ) {
      throw new ExtensionError("invalid_configuration", "this tab cannot be shared");
    }
    assertUrlAllowed(tab.url ?? "", this.settings.protectedDomains);
    await this.personal.share(tab.id, sessionId);
  }

  /** The owner clicked the notification, so bringing the tab forward is what they asked for. */
  private async showHandoffTab(notificationId: string): Promise<void> {
    const tabId = this.handoffs.tabOfNotification(notificationId);
    if (tabId !== undefined) {
      await this.api.tabs.update(tabId, { active: true });
      const { windowId } = await this.api.tabs.get(tabId);
      await this.api.windows.update(windowId, { focused: true });
    }
  }

  // Updates

  private finishUpdateWhenIdle(): void {
    const busy =
      this.groups.activeCount > 0 ||
      this.groups.hasCleanupBacklog() ||
      this.personal.titles.length > 0 ||
      this.personal.sharedTabId !== undefined ||
      this.borrowed.activeCount > 0 ||
      this.handoffs.count > 0 ||
      this.blindLoginSessions.size > 0 ||
      this.pendingLoginHandoffTabs.size > 0;
    if (this.pendingUpdate === undefined || busy || this.reloading) {
      return;
    }
    this.reloading = true;
    this.send({ type: "update_status", state: "ready", version: this.pendingUpdate });
    setTimeout(() => {
      this.api.runtime.reload();
    }, RELOAD_DELAY_MS);
  }

  // Popup

  private isPopup(sender: MessageSender): boolean {
    return sender.url?.split(/[?#]/)[0] === this.api.runtime.getURL("popup.html");
  }

  private async popupRequest(message: JsonObject): Promise<{ state: PopupState }> {
    const { value } = message;
    switch (message.type) {
      case "popup.state":
        break;
      case "popup.consent":
        await this.saveOwner({ acceptedConsent: CONSENT_REVISION, enabled: true });
        break;
      case "popup.enabled":
        await this.saveOwner({ enabled: value === true });
        break;
      case "popup.allowOwnerTabs":
        if (this.settings.ownerTabsLocked) {
          throw new ExtensionError(
            "invalid_configuration",
            "owner tab access policy is managed by your organization",
          );
        }
        await this.saveOwner({ allowTaskScopedOwnerTabs: value === true });
        break;
      case "popup.useTabGroups":
        if (this.settings.useTabGroupsLocked) {
          throw new ExtensionError(
            "invalid_configuration",
            "tab grouping policy is managed by your organization",
          );
        }
        await this.saveOwner({ useTabGroups: value === true });
        break;
      case "popup.detachBorrowed":
        if (typeof value !== "string" || value.length === 0) {
          throw new ExtensionError("invalid_message", "missing lease identifier");
        }
        await this.borrowed.detach(value, "owner_detach");
        this.finishUpdateWhenIdle();
        break;
      case "popup.detachAllBorrowed":
        await this.borrowed.detachAll("owner_detach");
        this.finishUpdateWhenIdle();
        break;
      case "popup.telemetry":
        if (!isTelemetryMode(value) || this.settings.telemetryLocked) {
          throw new ExtensionError("invalid_configuration", "telemetry mode cannot be changed");
        }
        await this.saveOwner({ telemetryMode: value });
        break;
      case "popup.protect": {
        const domains = addProtectedDomain(this.owner.protectedDomains, String(value));
        await this.saveOwner({ protectedDomains: domains });
        break;
      }
      case "popup.unprotect":
        await this.saveOwner({
          protectedDomains: this.owner.protectedDomains.filter((domain) => domain !== value),
        });
        break;
      case "popup.share": {
        const query = { active: true, lastFocusedWindow: true };
        const [tab] = await this.call(this.api.tabs.query(query));
        if (tab === undefined) {
          throw new ExtensionError("invalid_configuration", "there is no active tab");
        }
        await this.shareTab(tab, typeof value === "string" ? value : undefined);
        this.syncActionBadge().catch(logFailure);
        break;
      }
      case "popup.revoke":
        await this.personal.revoke();
        this.syncActionBadge().catch(logFailure);
        this.finishUpdateWhenIdle();
        break;
      case "popup.dismissReview":
        await this.groups.dismissReview();
        break;
      default:
        throw new ExtensionError("invalid_message", "unknown popup request");
    }
    return { state: this.popupState() };
  }

  private async saveOwner(change: Partial<OwnerSettings>): Promise<void> {
    const next = { ...this.owner, ...change };
    // Stop first: a pause must work even when storage does not answer.
    if (!next.enabled) {
      this.owner = next;
      this.settings = { ...this.settings, allowed: false, allowTaskScopedOwnerTabs: false };
      await this.stop("paused");
    } else if (!next.allowTaskScopedOwnerTabs) {
      await this.borrowed.detachAll("policy_disabled");
    }
    await this.call(this.api.storage.local.set({ [SETTINGS_KEY]: next }));
    await this.reloadSettings();
  }

  private popupState(): PopupState {
    const { settings } = this;
    return {
      connection: this.state,
      enabled: this.owner.enabled && !settings.enabledLocked,
      enabledLocked: settings.enabledLocked,
      consented: settings.consented,
      telemetryMode: settings.telemetryMode,
      telemetryLocked: settings.telemetryLocked,
      sessions: this.sessions,
      ownerReviewGroups: this.groups.reviewCount,
      tabShared: this.personal.sharedTabId !== undefined,
      shareWaiting: this.personal.isWaiting,
      ownerDomains: [...this.owner.protectedDomains],
      enforcedDomains: settings.protectedDomains.filter(
        (domain) => !this.owner.protectedDomains.includes(domain),
      ),
      allowTaskScopedOwnerTabs: settings.allowTaskScopedOwnerTabs,
      ownerTabsLocked: settings.ownerTabsLocked,
      useTabGroups: settings.useTabGroups,
      useTabGroupsLocked: settings.useTabGroupsLocked,
      borrowedTabs: this.borrowed.summaries(),
      ownerTabAudit: this.borrowed.auditEntries(10),
    };
  }

  private setState(state: ConnectionState): void {
    this.state = state;
  }

  private async syncActionBadge(): Promise<void> {
    if (this.borrowed.activeCount > 0 || this.personal.sharedTabId !== undefined) {
      if (this.groups.activeCount === 0) {
        await this.api.action.setBadgeText({ text: "" }).catch(() => undefined);
      }
      return;
    }
    const count = this.groups.activeCount;
    if (count > 0) {
      await Promise.allSettled([
        this.api.action.setBadgeBackgroundColor({ color: SESSION_BADGE_COLOR }),
        this.api.action.setBadgeText({ text: String(count) }),
      ]);
    } else {
      await this.api.action.setBadgeText({ text: "" }).catch(() => undefined);
    }
  }

  private broadcast(): void {
    this.syncActionBadge().catch(logFailure);
    // Rejects when no popup is open.
    this.api.runtime.sendMessage({ type: "state.changed" }).catch(() => undefined);
  }

  private send(message: ExtensionMessage): void {
    try {
      this.port?.postMessage(message);
    } catch (error) {
      logFailure(error);
    }
  }

  private call<T>(promise: Promise<T>): Promise<T> {
    return withTimeout(promise, API_TIMEOUT_MS, "browser call");
  }
}

/** Logs to the extension's own console only, without page data. */
function logFailure(error: unknown): void {
  console.warn(`oxi-browser-use: ${describeError(error)}`);
}

const api = extensionApi();
if (api !== undefined) {
  new ExtensionController(api).start().catch(logFailure);
}
