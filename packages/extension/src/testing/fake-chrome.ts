// In-memory Chrome for unit tests. It models the behavior that matters for tab ownership: groups
// vanish with their last tab, saved groups leave ghosts, and a restart clears `storage.session`.

import type {
  ChromeApi,
  ChromeEvent,
  ChromePort,
  ChromeTab,
  ChromeTabGroup,
  Debuggee,
  MessageSender,
  NotificationOptions,
  StorageArea,
} from "../chrome.ts";
import type { JsonObject } from "../protocol.ts";

export const EXTENSION_ID = "abcdefghijklmnopabcdefghijklmnop";

export class FakeEvent<Args extends unknown[], Result = void> implements ChromeEvent<Args, Result> {
  private readonly listeners: ((...args: Args) => Result)[] = [];

  get listenerCount(): number {
    return this.listeners.length;
  }

  addListener(listener: (...args: Args) => Result): void {
    this.listeners.push(listener);
  }

  removeListener(listener: (...args: Args) => Result): void {
    const index = this.listeners.indexOf(listener);
    if (index >= 0) this.listeners.splice(index, 1);
  }

  emit(...args: Args): Result[] {
    return this.listeners.map((listener) => listener(...args));
  }
}

class FakeStorage implements StorageArea {
  data: JsonObject = {};
  failure: Error | undefined;

  async get(keys: string | string[] | null): Promise<JsonObject> {
    if (this.failure !== undefined) {
      throw this.failure;
    }
    const wanted = keys === null ? Object.keys(this.data) : [keys].flat();
    return structuredClone(
      Object.fromEntries(
        wanted.flatMap((key) => (key in this.data ? [[key, this.data[key]]] : [])),
      ),
    );
  }

  async set(items: JsonObject): Promise<void> {
    Object.assign(this.data, structuredClone(items));
  }
}

export class FakePort implements ChromePort {
  readonly sent: JsonObject[] = [];
  readonly onMessage = new FakeEvent<[unknown]>();
  readonly onDisconnect = new FakeEvent<[]>();
  connected = true;

  postMessage(message: unknown): void {
    this.sent.push(structuredClone(message) as JsonObject);
  }

  disconnect(): void {
    this.connected = false;
  }

  ofType(type: string): JsonObject[] {
    return this.sent.filter((message) => message.type === type);
  }
}

type MutableChromeTab = { -readonly [K in keyof ChromeTab]: ChromeTab[K] } & { id: number };

export class FakeChrome {
  focusedWindowId = 1;
  // Login-only listeners are installed for a focus change, never at startup.
  readonly focusEvents = {
    tabActivated: new FakeEvent<[{ tabId: number; windowId: number }]>(),
    windowFocusChanged: new FakeEvent<[number]>(),
  };
  /** Order of calls that change the browser, for example `ungroup:1`. */
  readonly log: string[] = [];
  /** Groups whose last tab was removed while still grouped. Chrome would keep them as ghosts. */
  readonly ghosts: number[] = [];
  readonly tabs = new Map<number, MutableChromeTab>();
  readonly groups = new Map<number, ChromeTabGroup>();
  readonly session = new FakeStorage();
  readonly local = new FakeStorage();
  readonly managed = new FakeStorage();
  readonly ports: FakePort[] = [];
  readonly attached = new Set<number>();
  readonly commands: { target: Debuggee; method: string; params: JsonObject }[] = [];
  readonly scripts: { tabId: number; name: string; args: unknown[] }[] = [];
  readonly badges = new Map<number, string>();
  readonly notifications = new Map<string, NotificationOptions>();
  readonly alarms = new Set<string>();
  readonly alarmOptions = new Map<string, { delayInMinutes?: number; periodInMinutes?: number }>();
  /** Tabs that refuse to close, like a page with an open "Leave site?" dialog. */
  readonly stuckTabs = new Set<number>();
  reloads = 0;
  ungroupFailures = 0;
  attachFailures = 0;
  groupCalls = 0;
  groupUpdateCalls = 0;
  respondToCommand: (method: string, params: JsonObject) => JsonObject = () => ({});
  readonly api: ChromeApi;
  private nextId = 100;

  readonly events = {
    message: new FakeEvent<[unknown, MessageSender, (response: unknown) => void], boolean>(),
    updateAvailable: new FakeEvent<[{ version: string }]>(),
    startup: new FakeEvent<[]>(),
    installed: new FakeEvent<[]>(),
    tabCreated: new FakeEvent<[ChromeTab]>(),
    tabUpdated: new FakeEvent<
      [
        number,
        {
          url?: string;
          title?: string;
          groupId?: number;
          status?: string;
          readonly pinned?: boolean;
        },
        ChromeTab,
      ]
    >(),
    tabRemoved: new FakeEvent<[number]>(),
    tabReplaced: new FakeEvent<[number, number]>(),
    groupCreated: new FakeEvent<[ChromeTabGroup]>(),
    groupUpdated: new FakeEvent<[ChromeTabGroup]>(),
    groupRemoved: new FakeEvent<[ChromeTabGroup]>(),
    storageChanged: new FakeEvent<[Record<string, unknown>, string]>(),
    debuggerEvent: new FakeEvent<[Debuggee, string, JsonObject | undefined]>(),
    debuggerDetach: new FakeEvent<[Debuggee, string]>(),
    notificationClicked: new FakeEvent<[string]>(),
    notificationButton: new FakeEvent<[string, number]>(),
    alarm: new FakeEvent<[{ name: string }]>(),
    menuClicked: new FakeEvent<[{ menuItemId: string | number }, ChromeTab | undefined]>(),
    beforeNavigate: new FakeEvent<[{ tabId: number; frameId: number; url: string }]>(),
    committed: new FakeEvent<[{ tabId: number; frameId: number; url: string }]>(),
    completed: new FakeEvent<[{ tabId: number; frameId: number; url: string }]>(),
    navigationTarget: new FakeEvent<[{ sourceTabId: number; tabId: number; url: string }]>(),
  };

  constructor() {
    this.api = this.createApi();
  }

  /** Add a tab the way a person would. */
  openUserTab(url: string, groupId = -1, openerTabId?: number, pinned = false): number {
    const id = this.nextId;
    this.nextId += 1;
    this.tabs.set(id, {
      id,
      windowId: 1,
      groupId,
      active: false,
      pinned,
      url,
      title: url,
      ...(openerTabId === undefined ? {} : { openerTabId }),
    });
    return id;
  }

  liveTabIds(): number[] {
    return [...this.tabs.keys()];
  }

  /** Quit and reopen the browser with session restore: same tabs and titles, new IDs. */
  restart(): void {
    this.session.data = {};
    this.attached.clear();
    const tabs = [...this.tabs.values()];
    const groups = [...this.groups.values()];
    this.tabs.clear();
    this.groups.clear();
    const newIds = new Map(groups.map((group) => [group.id, group.id + 5_000]));
    for (const group of groups) {
      const id = newIds.get(group.id) ?? -1;
      this.groups.set(id, { ...group, id });
    }
    for (const tab of tabs) {
      this.openUserTab(
        tab.url ?? "",
        newIds.get(tab.groupId) ?? -1,
        undefined,
        tab.pinned === true,
      );
    }
  }

  get port(): FakePort {
    const port = this.ports.at(-1);
    if (port === undefined) {
      throw new Error("the extension did not connect");
    }
    return port;
  }

  private tab(tabId: number): MutableChromeTab {
    const tab = this.tabs.get(tabId);
    if (tab === undefined) {
      throw new Error(`No tab with id: ${tabId}.`);
    }
    return tab;
  }

  private setGroup(tab: MutableChromeTab, groupId: number): void {
    const previous = tab.groupId;
    tab.groupId = groupId;
    this.dropEmptyGroup(previous);
    this.events.tabUpdated.emit(tab.id, { groupId }, { ...tab });
  }

  private dropEmptyGroup(groupId: number): boolean {
    const group = this.groups.get(groupId);
    if (group === undefined || [...this.tabs.values()].some((tab) => tab.groupId === groupId)) {
      return false;
    }
    this.groups.delete(groupId);
    this.events.groupRemoved.emit(group);
    return true;
  }

  private createApi(): ChromeApi {
    const { events } = this;
    return {
      runtime: {
        id: EXTENSION_ID,
        connectNative: () => {
          const port = new FakePort();
          this.ports.push(port);
          return port;
        },
        getManifest: () => ({ version: "0.1.0" }),
        getURL: (path) => `chrome-extension://${EXTENSION_ID}/${path}`,
        reload: () => {
          this.reloads += 1;
        },
        sendMessage: async () => {
          throw new Error("Could not establish connection. Receiving end does not exist.");
        },
        onMessage: events.message,
        onUpdateAvailable: events.updateAvailable,
        onStartup: events.startup,
        onInstalled: events.installed,
      },
      tabs: {
        create: async ({ url, active }) => {
          const id = this.openUserTab(url);
          const tab = this.tab(id);
          tab.active = active;
          this.log.push(`create:${id}`);
          return { ...tab };
        },
        get: async (tabId) => ({ ...this.tab(tabId) }),
        query: async ({ active, groupId }) =>
          [...this.tabs.values()]
            .filter((tab) => active === undefined || tab.active === active)
            .filter((tab) => groupId === undefined || tab.groupId === groupId)
            .map((tab) => ({ ...tab })),
        group: async ({ tabIds, groupId }) => {
          this.groupCalls += 1;
          const tabs = tabIds.map((id) => this.tab(id));
          const id = groupId ?? this.nextId;
          if (groupId === undefined) {
            this.nextId += 1;
            this.groups.set(id, { id, windowId: 1, title: "", color: "grey" });
          }
          for (const tab of tabs) {
            this.setGroup(tab, id);
          }
          return id;
        },
        ungroup: async (tabIds) => {
          if (this.ungroupFailures > 0) {
            this.ungroupFailures -= 1;
            throw new Error("Tabs cannot be edited right now (user may be dragging a tab).");
          }
          this.log.push(`ungroup:${tabIds.join(",")}`);
          for (const id of tabIds) {
            this.setGroup(this.tab(id), -1);
          }
        },
        remove: async (tabIds) => {
          for (const id of tabIds) {
            const tab = this.tab(id);
            this.log.push(`remove:${id}`);
            if (!this.stuckTabs.has(id)) {
              this.tabs.delete(id);
              if (this.dropEmptyGroup(tab.groupId)) {
                this.ghosts.push(tab.groupId);
              }
              events.tabRemoved.emit(id);
            }
          }
        },
        update: async (tabId, { active, url, pinned }) => {
          const tab = this.tab(tabId);
          if (active && !tab.active) {
            for (const other of this.tabs.values()) {
              if (other.windowId === tab.windowId) other.active = other.id === tabId;
            }
            this.focusEvents.tabActivated.emit({ tabId, windowId: tab.windowId });
          } else if (active === false) {
            tab.active = false;
          }
          if (url !== undefined) {
            this.log.push(`navigate:${tabId}:${url}`);
            tab.url = url;
            tab.title = url;
          }
          if (pinned !== undefined && tab.pinned !== pinned) {
            tab.pinned = pinned;
            if (pinned && tab.groupId !== -1) {
              this.setGroup(tab, -1);
            }
            events.tabUpdated.emit(tabId, { pinned }, { ...tab });
          }
        },
        onCreated: events.tabCreated,
        onActivated: this.focusEvents.tabActivated,
        onUpdated: events.tabUpdated,
        onRemoved: events.tabRemoved,
        onReplaced: events.tabReplaced,
      },
      tabGroups: {
        query: async () => [...this.groups.values()].map((group) => ({ ...group })),
        update: async (groupId, options) => {
          this.groupUpdateCalls += 1;
          const group = this.groups.get(groupId);
          if (group === undefined) {
            throw new Error(`No group with id: ${groupId}.`);
          }
          Object.assign(group, options);
          events.groupUpdated.emit({ ...group });
        },
        onCreated: events.groupCreated,
        onUpdated: events.groupUpdated,
        onRemoved: events.groupRemoved,
      },
      windows: {
        get: async (windowId) => ({ focused: windowId === this.focusedWindowId }),
        onFocusChanged: this.focusEvents.windowFocusChanged,
        update: async (windowId, options) => {
          if (options.focused && this.focusedWindowId !== windowId) {
            this.focusedWindowId = windowId;
            this.focusEvents.windowFocusChanged.emit(windowId);
          }
        },
      },
      storage: {
        session: this.session,
        local: this.local,
        managed: this.managed,
        onChanged: events.storageChanged,
      },
      debugger: {
        attach: async ({ tabId = -1 }) => {
          this.tab(tabId);
          if (this.attachFailures > 0) {
            this.attachFailures -= 1;
            throw new Error("Cannot access a chrome-extension:// URL of different extension");
          }
          this.attached.add(tabId);
        },
        detach: async ({ tabId = -1 }) => {
          this.log.push(`detach:${tabId}`);
          this.attached.delete(tabId);
        },
        sendCommand: async (target, method, params) => {
          if (!this.attached.has(target.tabId ?? -1)) {
            throw new Error("Debugger is not attached to the tab.");
          }
          this.commands.push({ target, method, params });
          return this.respondToCommand(method, params);
        },
        getTargets: async () =>
          [...this.tabs.keys()].map((tabId) => ({ id: `target-${tabId}`, tabId })),
        onEvent: events.debuggerEvent,
        onDetach: events.debuggerDetach,
      },
      scripting: {
        executeScript: async ({ target, func, args }) => {
          this.scripts.push({ tabId: target.tabId, name: func.name, args });
        },
      },
      action: {
        setBadgeText: async ({ tabId = -1, text }) => {
          this.badges.set(tabId, text);
        },
        setBadgeBackgroundColor: async () => undefined,
        setTitle: async () => undefined,
      },
      notifications: {
        create: async (id, options) => {
          this.notifications.set(id, options);
          return id;
        },
        clear: async (id) => this.notifications.delete(id),
        onClicked: events.notificationClicked,
        onButtonClicked: events.notificationButton,
      },
      alarms: {
        create: async (name, options) => {
          this.alarms.add(name);
          this.alarmOptions.set(name, { ...options });
        },
        clear: async (name) => {
          this.alarmOptions.delete(name);
          return this.alarms.delete(name);
        },
        onAlarm: events.alarm,
      },
      contextMenus: {
        create: (_options, done) => {
          done();
        },
        removeAll: async () => undefined,
        onClicked: events.menuClicked,
      },
      webNavigation: {
        onBeforeNavigate: events.beforeNavigate,
        onCommitted: events.committed,
        onCompleted: events.completed,
        onCreatedNavigationTarget: events.navigationTarget,
      },
      i18n: {
        getMessage: (name) => name,
        getUILanguage: () => "en",
      },
    };
  }
}

/** Let queued promise work finish. */
export async function settle(ms = 5): Promise<void> {
  await Bun.sleep(ms);
}
