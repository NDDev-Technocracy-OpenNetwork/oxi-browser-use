import type { ChromeApi, ChromeTab } from "./chrome.ts";
import { withTimeout } from "./restore.ts";

export interface LoginFocusDeps {
  readonly api: ChromeApi;
  readonly ownedTabIds: () => readonly number[];
  readonly ownsLiveTab: (tab: ChromeTab) => boolean;
  readonly signal: AbortSignal;
}

// Never enumerate the user's tabs or focus a window. Only trade places with
// a live sibling in the same session and the already focused window.
export function loginFocus(deps: LoginFocusDeps, tabId: number, timeoutMs: number) {
  const { tabs, windows } = deps.api;
  let previous: number | undefined;
  let windowId: number | undefined;
  let interrupted = false;
  let activating = false;
  const onActivated = (info: { tabId: number; windowId: number }) => {
    if (info.windowId !== windowId) return;
    if (activating && info.tabId === tabId) {
      activating = false;
    } else {
      interrupted = true;
    }
  };
  const onFocusChanged = () => {
    interrupted = true;
  };

  const readOwned = async (id: number) => {
    if (!deps.ownedTabIds().includes(id)) return;
    const tab = await withTimeout(tabs.get(id), timeoutMs, "login tab state");
    return tab.id === id && tab.windowId === windowId && deps.ownsLiveTab(tab) ? tab : undefined;
  };
  const focused = async () => {
    if (windowId === undefined || interrupted) return false;
    const state = await withTimeout(windows.get(windowId), timeoutMs, "login window state");
    return state.focused && !interrupted;
  };

  const acquire = async (expectedWindow: number): Promise<boolean> => {
    if (windowId === undefined) {
      windowId = expectedWindow;
      tabs.onActivated.addListener(onActivated);
      windows.onFocusChanged.addListener(onFocusChanged);
    }
    if (windowId !== expectedWindow || interrupted || deps.signal.aborted) return false;
    const target = await readOwned(tabId);
    if (target === undefined || !(await focused())) return false;
    if (target.active) return true;
    if (previous !== undefined) return false;

    const siblings = await Promise.all(
      deps
        .ownedTabIds()
        .filter((id) => id !== tabId)
        .map(readOwned),
    );
    const prior = siblings.find((tab) => tab?.active);
    if (prior?.id === undefined || !(await focused())) return false;
    if (!deps.ownsLiveTab(target) || !deps.ownsLiveTab(prior) || deps.signal.aborted) return false;
    activating = true;
    await withTimeout(tabs.update(tabId, { active: true }), timeoutMs, "activate login tab");
    if (!(await readOwned(tabId))?.active || interrupted) return false;
    previous = prior.id;
    return true;
  };

  const restore = async (): Promise<void> => {
    try {
      if (previous === undefined || interrupted) return;
      const [target, prior] = await Promise.all([readOwned(tabId), readOwned(previous)]);
      if (!target?.active || prior === undefined || !(await focused())) return;
      if (!deps.ownsLiveTab(target) || !deps.ownsLiveTab(prior)) return;
      await withTimeout(tabs.update(previous, { active: true }), timeoutMs, "restore session tab");
    } finally {
      if (windowId !== undefined) {
        tabs.onActivated.removeListener(onActivated);
        windows.onFocusChanged.removeListener(onFocusChanged);
      }
    }
  };
  return { acquire, restore };
}
