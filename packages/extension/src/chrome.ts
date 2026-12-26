// Typed subset of the Chrome extension API that this extension uses. Modules take the API as a
// parameter, so tests run against a complete in-memory implementation instead of a global.

export interface ChromeEvent<Args extends unknown[], Result = void> {
  addListener(listener: (...args: Args) => Result): void;
}

interface FocusEvent<T> extends ChromeEvent<[T]> {
  removeListener(listener: (event: T) => void): void;
}

export interface ChromeTab {
  id?: number;
  openerTabId?: number;
  windowId: number;
  groupId: number;
  active: boolean;
  readonly pinned?: boolean;
  status?: string;
  url?: string;
  pendingUrl?: string;
  title?: string;
}

export interface ChromeTabGroup {
  id: number;
  windowId: number;
  title?: string;
  color: string;
}

export interface ChromePort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: ChromeEvent<[unknown]>;
  onDisconnect: ChromeEvent<[]>;
}

export interface Debuggee {
  tabId?: number;
  sessionId?: string;
}

export interface MessageSender {
  id?: string;
  url?: string;
  tab?: ChromeTab;
}

export interface StorageArea {
  get(keys: string | string[] | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
}

export interface NotificationOptions {
  type: "basic";
  iconUrl: string;
  title: string;
  message: string;
  buttons?: { title: string }[];
  requireInteraction?: boolean;
}

export interface ScriptInjection<Args extends unknown[]> {
  target: { tabId: number };
  world: "ISOLATED";
  func: (...args: Args) => unknown;
  args: Args;
}

type MessageListener = (
  message: unknown,
  sender: MessageSender,
  sendResponse: (response: unknown) => void,
) => boolean;

export interface ChromeApi {
  runtime: {
    id: string;
    lastError?: { message?: string } | undefined;
    connectNative(host: string): ChromePort;
    getManifest(): { version: string };
    getURL(path: string): string;
    reload(): void;
    sendMessage(message: unknown): Promise<unknown>;
    onMessage: { addListener(listener: MessageListener): void };
    onUpdateAvailable: ChromeEvent<[{ version: string }]>;
    onStartup: ChromeEvent<[]>;
    onInstalled: ChromeEvent<[]>;
  };
  tabs: {
    create(options: { url: string; active: boolean; windowId?: number }): Promise<ChromeTab>;
    get(tabId: number): Promise<ChromeTab>;
    query(query: {
      active?: boolean;
      lastFocusedWindow?: boolean;
      groupId?: number;
    }): Promise<ChromeTab[]>;
    group(options: {
      tabIds: number[];
      groupId?: number;
      createProperties?: { windowId?: number };
    }): Promise<number>;
    ungroup(tabIds: number[]): Promise<void>;
    remove(tabIds: number[]): Promise<void>;
    update(
      tabId: number,
      options: { active?: boolean; url?: string; pinned?: boolean },
    ): Promise<unknown>;
    onCreated: ChromeEvent<[ChromeTab]>;
    onActivated: FocusEvent<{ tabId: number; windowId: number }>;
    onUpdated: ChromeEvent<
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
    >;
    onRemoved: ChromeEvent<[number]>;
    onReplaced: ChromeEvent<[number, number]>;
  };
  tabGroups: {
    query(query: Record<string, never>): Promise<ChromeTabGroup[]>;
    update(groupId: number, options: { title: string; color: string }): Promise<unknown>;
    onCreated: ChromeEvent<[ChromeTabGroup]>;
    onUpdated: ChromeEvent<[ChromeTabGroup]>;
    onRemoved: ChromeEvent<[ChromeTabGroup]>;
  };
  windows: {
    get(windowId: number): Promise<{ focused: boolean }>;
    onFocusChanged: FocusEvent<number>;
    update(windowId: number, options: { focused: boolean }): Promise<unknown>;
  };
  storage: {
    session: StorageArea;
    local: StorageArea;
    managed: Pick<StorageArea, "get">;
    onChanged: ChromeEvent<[Record<string, unknown>, string]>;
  };
  debugger: {
    attach(target: Debuggee, version: string): Promise<void>;
    detach(target: Debuggee): Promise<void>;
    sendCommand(
      target: Debuggee,
      method: string,
      params: Record<string, unknown>,
    ): Promise<Record<string, unknown> | undefined>;
    getTargets(): Promise<{ id: string; tabId?: number }[]>;
    onEvent: ChromeEvent<[Debuggee, string, Record<string, unknown> | undefined]>;
    onDetach: ChromeEvent<[Debuggee, string]>;
  };
  scripting: {
    executeScript<Args extends unknown[]>(injection: ScriptInjection<Args>): Promise<unknown>;
  };
  action: {
    setBadgeText(details: { text: string; tabId?: number }): Promise<void>;
    setBadgeBackgroundColor(details: { color: string; tabId?: number }): Promise<void>;
    setTitle(details: { title: string; tabId?: number }): Promise<void>;
  };
  notifications: {
    create(id: string, options: NotificationOptions): Promise<string>;
    clear(id: string): Promise<boolean>;
    onClicked: ChromeEvent<[string]>;
    onButtonClicked: ChromeEvent<[string, number]>;
  };
  alarms: {
    create(
      name: string,
      options: { delayInMinutes?: number; periodInMinutes?: number },
    ): Promise<void>;
    clear(name: string): Promise<boolean>;
    onAlarm: ChromeEvent<[{ name: string }]>;
  };
  contextMenus: {
    create(options: { id: string; title: string; contexts: ["action"] }, done: () => void): void;
    removeAll(): Promise<void>;
    onClicked: ChromeEvent<[{ menuItemId: string | number }, ChromeTab | undefined]>;
  };
  webNavigation: {
    onBeforeNavigate: ChromeEvent<[{ tabId: number; frameId: number; url: string }]>;
    onCommitted: ChromeEvent<[{ tabId: number; frameId: number; url: string }]>;
    onCompleted: ChromeEvent<[{ tabId: number; frameId: number; url: string }]>;
    onCreatedNavigationTarget: ChromeEvent<[{ sourceTabId: number; tabId: number; url: string }]>;
  };
  i18n: {
    getMessage(name: string, substitutions?: string[]): string;
    getUILanguage(): string;
  };
}

/** The extension API of the current context, or `undefined` outside an extension. */
export function extensionApi(): ChromeApi | undefined {
  const api = (globalThis as { chrome?: ChromeApi }).chrome;
  return api?.runtime?.id === undefined ? undefined : api;
}
