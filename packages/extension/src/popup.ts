// Toolbar popup: consent, kill switch, tab sharing, telemetry mode, and protected domains.

import type { ConnectionState } from "./background.ts";
import type { ChromeApi } from "./chrome.ts";
import { extensionApi } from "./chrome.ts";
import type { OwnerTabAuditEntry, TelemetryMode } from "./contract.generated.ts";
import type { BorrowedTabSummary, SessionTitle } from "./groups.ts";
import { isObject } from "./protocol.ts";

const SCROLL_STEP = 40;

export interface PopupState {
  readonly connection: ConnectionState;
  readonly enabled: boolean;
  readonly enabledLocked: boolean;
  readonly consented: boolean;
  readonly telemetryMode: TelemetryMode;
  readonly telemetryLocked: boolean;
  readonly sessions: readonly SessionTitle[];
  readonly ownerReviewGroups: number;
  readonly tabShared: boolean;
  /** The shared tab goes to the next session that opens. */
  readonly shareWaiting: boolean;
  /** Domains the owner added and can remove. */
  readonly ownerDomains: readonly string[];
  /** Domains set by the organization or the host. */
  readonly enforcedDomains: readonly string[];
  readonly allowTaskScopedOwnerTabs: boolean;
  readonly ownerTabsLocked: boolean;
  readonly useTabGroups: boolean;
  readonly useTabGroupsLocked: boolean;
  readonly borrowedTabs: readonly BorrowedTabSummary[];
  readonly ownerTabAudit: readonly OwnerTabAuditEntry[];
}

export interface PopupView {
  readonly statusKey: string;
  readonly showConsent: boolean;
  readonly showControls: boolean;
  readonly shareKey: "shareTab" | "revokeTab";
  readonly shareDisabled: boolean;
  /** With several sessions the owner has to pick the one that gets the tab. */
  readonly showSessionChoice: boolean;
  readonly showReview: boolean;
  readonly showBorrowed: boolean;
  readonly showAudit: boolean;
  readonly domains: readonly { name: string; removable: boolean }[];
}

const STATUS_KEYS: Record<ConnectionState, string> = {
  starting: "statusStarting",
  consent_required: "statusConsent",
  paused: "statusPaused",
  policy_unreadable: "statusPolicyUnreadable",
  host_unavailable: "statusHostUnavailable",
  version_mismatch: "statusVersionMismatch",
  host_disabled: "statusHostDisabled",
  ready: "statusReady",
};

export function popupView(state: PopupState): PopupView {
  return {
    statusKey: state.enabledLocked ? "statusManagedOff" : STATUS_KEYS[state.connection],
    showConsent: !state.consented,
    showControls: state.consented,
    shareKey: state.tabShared ? "revokeTab" : "shareTab",
    // Revoking must work in every state; sharing needs a connected host.
    shareDisabled: !state.tabShared && state.connection !== "ready",
    showSessionChoice: !state.tabShared && state.sessions.length > 1,
    showReview: state.ownerReviewGroups > 0,
    showBorrowed: state.borrowedTabs.length > 0,
    showAudit: state.ownerTabAudit.length > 0,
    domains: [
      ...state.enforcedDomains.map((name) => ({ name, removable: false })),
      ...state.ownerDomains.map((name) => ({ name, removable: true })),
    ],
  };
}

/**
 * Scroll the consent text with the arrow keys. Chrome on macOS does not scroll a focused region
 * inside an extension popup by itself. Returns whether the key was handled.
 */
export function scrollWithArrows(
  key: string,
  region: Pick<HTMLElement, "scrollTop" | "scrollHeight" | "clientHeight">,
): boolean {
  if (key !== "ArrowDown" && key !== "ArrowUp") {
    return false;
  }
  const end = Math.max(0, region.scrollHeight - region.clientHeight);
  const next = region.scrollTop + (key === "ArrowDown" ? SCROLL_STEP : -SCROLL_STEP);
  region.scrollTop = Math.min(end, Math.max(0, next));
  return true;
}

function byId<T extends HTMLElement>(id: string, type: new () => T): T {
  const element = document.getElementById(id);
  if (!(element instanceof type)) {
    throw new Error(`popup.html has no #${id}`);
  }
  return element;
}

function startPopup(api: ChromeApi): void {
  const translate = (key: string, ...values: string[]): string => api.i18n.getMessage(key, values);
  const status = byId("status", HTMLParagraphElement);
  const failure = byId("failure", HTMLParagraphElement);
  const consent = byId("consent", HTMLElement);
  const consentText = byId("consent-text", HTMLDivElement);
  const controls = byId("controls", HTMLElement);
  const enabled = byId("enabled", HTMLInputElement);
  const allowOwnerTabs = byId("allow-owner-tabs", HTMLInputElement);
  const useTabGroups = byId("use-tab-groups", HTMLInputElement);
  const borrowed = byId("borrowed", HTMLElement);
  const borrowedList = byId("borrowed-list", HTMLUListElement);
  const detachAllBorrowed = byId("detach-all-borrowed", HTMLButtonElement);
  const audit = byId("audit", HTMLElement);
  const auditList = byId("audit-list", HTMLUListElement);
  const share = byId("share", HTMLButtonElement);
  const shareChoice = byId("share-choice", HTMLLabelElement);
  const shareSession = byId("share-session", HTMLSelectElement);
  const shareWaiting = byId("share-waiting", HTMLParagraphElement);
  const telemetry = byId("telemetry", HTMLSelectElement);
  const sessions = byId("sessions", HTMLElement);
  const reviewCount = byId("review-count", HTMLElement);
  const review = byId("review", HTMLElement);
  const domains = byId("domains", HTMLUListElement);
  const domainForm = byId("domain-form", HTMLFormElement);
  const domainInput = byId("domain", HTMLInputElement);
  let current: PopupState | undefined;

  function render(state: PopupState): void {
    current = state;
    const view = popupView(state);
    status.textContent = translate(view.statusKey);
    status.dataset.state = state.connection;
    consent.hidden = !view.showConsent;
    controls.hidden = !view.showControls;
    enabled.checked = state.enabled;
    enabled.disabled = state.enabledLocked;
    allowOwnerTabs.checked = state.allowTaskScopedOwnerTabs;
    allowOwnerTabs.disabled = state.ownerTabsLocked || !state.enabled;
    useTabGroups.checked = state.useTabGroups;
    useTabGroups.disabled = state.useTabGroupsLocked;
    borrowed.hidden = !view.showBorrowed;
    borrowedList.replaceChildren(...state.borrowedTabs.map(borrowedItem));
    audit.hidden = !view.showAudit;
    auditList.replaceChildren(...state.ownerTabAudit.map(auditItem));
    share.textContent = translate(view.shareKey);
    share.disabled = view.shareDisabled;
    share.dataset.shared = String(state.tabShared);
    shareChoice.hidden = !view.showSessionChoice;
    renderSessionChoice(state.sessions);
    shareWaiting.hidden = !state.shareWaiting;
    telemetry.value = state.telemetryMode;
    telemetry.disabled = state.telemetryLocked;
    sessions.textContent = String(state.sessions.length);
    reviewCount.textContent = String(state.ownerReviewGroups);
    review.hidden = !view.showReview;
    domains.replaceChildren(...view.domains.map(domainItem));
  }

  /** Keeps the current choice, because the list can change while the popup is open. */
  function renderSessionChoice(choices: readonly SessionTitle[]): void {
    const chosen = shareSession.value;
    shareSession.replaceChildren(...choices.map(({ id, title }) => new Option(title, id)));
    if (choices.some(({ id }) => id === chosen)) {
      shareSession.value = chosen;
    }
  }

  function borrowedItem(entry: BorrowedTabSummary): HTMLLIElement {
    const item = document.createElement("li");
    const meta = document.createElement("div");
    meta.className = "borrowed-meta";
    const origin = document.createElement("strong");
    origin.textContent = entry.origin;
    const purpose = document.createElement("span");
    purpose.textContent = entry.purpose;
    const scope = document.createElement("small");
    scope.textContent = `${entry.taskId} · ${entry.agentId}`;
    meta.append(origin, purpose, scope);
    const detach = document.createElement("button");
    detach.type = "button";
    detach.className = "danger";
    detach.textContent = translate("detachTab");
    detach.dataset.leaseId = entry.leaseId;
    detach.addEventListener("click", () => {
      void request("popup.detachBorrowed", entry.leaseId);
    });
    item.append(meta, detach);
    return item;
  }

  function auditItem(entry: OwnerTabAuditEntry): HTMLLIElement {
    const item = document.createElement("li");
    const meta = document.createElement("div");
    meta.className = "audit-meta";
    const origin = document.createElement("span");
    origin.textContent = `${entry.origin} — ${entry.purpose}`;
    const detail = document.createElement("small");
    const stateText =
      entry.detached_at === null
        ? translate("auditActive")
        : translate("auditDetached", entry.reason);
    detail.textContent = `${entry.task_id} · ${stateText}`;
    meta.append(origin, detail);
    item.append(meta);
    return item;
  }

  function domainItem(domain: { name: string; removable: boolean }): HTMLLIElement {
    const item = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = domain.name;
    item.append(name);
    if (domain.removable) {
      const remove = document.createElement("button");
      remove.type = "button";
      remove.textContent = "×";
      remove.setAttribute("aria-label", translate("removeDomain", domain.name));
      remove.addEventListener("click", () => {
        void request("popup.unprotect", domain.name);
      });
      item.append(remove);
    } else {
      const badge = document.createElement("small");
      badge.textContent = translate("managedDomain");
      item.append(badge);
    }
    return item;
  }

  /** Returns whether the service worker accepted the change. */
  async function request(type: string, value?: unknown): Promise<boolean> {
    failure.hidden = true;
    let accepted = false;
    try {
      const response = await api.runtime.sendMessage({ type, value });
      if (isObject(response) && isObject(response.state)) {
        render(response.state as unknown as PopupState);
        accepted = response.error === undefined;
      }
    } catch (error) {
      console.warn(error);
    }
    failure.hidden = accepted;
    return accepted;
  }

  for (const element of document.querySelectorAll<HTMLElement>("[data-i18n]")) {
    element.textContent = translate(element.dataset.i18n ?? "");
  }
  document.documentElement.lang = api.i18n.getUILanguage();
  document.documentElement.dataset.translated = "";

  consentText.addEventListener("keydown", (event) => {
    if (scrollWithArrows(event.key, consentText)) {
      event.preventDefault();
    }
  });
  byId("accept", HTMLButtonElement).addEventListener("click", () => {
    void request("popup.consent");
  });
  enabled.addEventListener("change", () => {
    void request("popup.enabled", enabled.checked);
  });
  allowOwnerTabs.addEventListener("change", () => {
    void request("popup.allowOwnerTabs", allowOwnerTabs.checked);
  });
  useTabGroups.addEventListener("change", () => {
    void request("popup.useTabGroups", useTabGroups.checked);
  });
  detachAllBorrowed.addEventListener("click", () => {
    void request("popup.detachAllBorrowed");
  });
  share.addEventListener("click", () => {
    if (current?.tabShared === true) {
      void request("popup.revoke");
    } else {
      void request("popup.share", shareSession.value || undefined);
    }
  });
  telemetry.addEventListener("change", () => {
    void request("popup.telemetry", telemetry.value);
  });
  byId("dismiss-review", HTMLButtonElement).addEventListener("click", () => {
    void request("popup.dismissReview");
  });
  domainForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void request("popup.protect", domainInput.value).then((accepted) => {
      if (accepted) {
        domainInput.value = "";
      }
    });
  });
  api.runtime.onMessage.addListener((message) => {
    if (isObject(message) && message.type === "state.changed") {
      void request("popup.state");
    }
    return false;
  });
  void request("popup.state");
}

const api = extensionApi();
if (api !== undefined && typeof document !== "undefined") {
  startPopup(api);
}
