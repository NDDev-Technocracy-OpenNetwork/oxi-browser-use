// SPDX-License-Identifier: Apache-2.0

import { existsSync, mkdirSync } from "node:fs";
import { createConnection } from "node:net";
import { parse } from "node:path";
import type { CDPSession, Download, Locator, Page } from "playwright-core";
import {
  MAX_UNIX_SOCKET_PATH_BYTES,
  resolveContainedArtifactPath,
  sanitizeArtifactFilename,
  scrubSensitiveText,
  validateUnixSocketPath,
} from "./security.ts";
import type {
  ExecutorSession,
  HandoffRequest,
  HandoffResult,
  ReleasePageRequest,
  ReleasePageResult,
  SessionBridge,
} from "./session.ts";
import { refToLocator, type SnapshotRefMap } from "./snapshot.ts";

const defaultCdpCache = new WeakMap<Page, CDPSession>();

/**
 * Retrieve or lazily create a cached Playwright `CDPSession` for a page, automatically
 * evicting the cache entry when the page closes.
 */
export async function getCDPSession(
  page: Page,
  cache: WeakMap<Page, CDPSession> = defaultCdpCache,
): Promise<CDPSession> {
  const existing = cache.get(page);
  if (existing !== undefined) {
    return existing;
  }
  const created = await page.context().newCDPSession(page);
  cache.set(page, created);
  page.once("close", () => {
    cache.delete(page);
  });
  return created;
}

// Setup may still be awaiting CDP when the execution is cancelled.
async function enableHelperDomains(
  cdp: CDPSession,
  domains: readonly ("DOM.enable" | "CSS.enable" | "Runtime.enable" | "Debugger.enable")[],
  removeListeners: () => void,
  signal?: AbortSignal,
): Promise<void> {
  signal?.addEventListener("abort", removeListeners, { once: true });
  try {
    for (const method of domains) {
      signal?.throwIfAborted();
      await cdp.send(method);
    }
  } catch (error) {
    removeListeners();
    throw error;
  } finally {
    signal?.removeEventListener("abort", removeListeners);
  }
}

export interface ParsedScriptInfo {
  readonly scriptId: string;
  readonly url: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly sourceMapURL?: string;
}

export interface StoredBreakpoint {
  readonly breakpointId: string;
  readonly urlOrRegex: string;
  readonly isRegex: boolean;
  readonly lineNumber: number;
  readonly columnNumber?: number;
  readonly condition?: string;
  readonly locationsCount: number;
}

export interface PausedCallFrameSummary {
  readonly callFrameId: string;
  readonly functionName: string;
  readonly url: string;
  readonly lineNumber: number;
  readonly columnNumber: number;
}

export interface PausedDebugState {
  readonly reason: string;
  readonly hitBreakpoints: readonly string[];
  readonly callFrames: readonly PausedCallFrameSummary[];
}

export interface PageDebugger {
  listScripts(filter?: string | RegExp): readonly ParsedScriptInfo[];
  setBreakpoint(
    urlOrRegex: string | RegExp,
    lineNumber: number,
    options?: { readonly columnNumber?: number; readonly condition?: string },
  ): Promise<StoredBreakpoint>;
  removeBreakpoint(breakpointId: string): Promise<void>;
  listBreakpoints(): readonly StoredBreakpoint[];
  setPauseOnExceptions(state: "none" | "uncaught" | "all"): Promise<void>;
  pause(): Promise<void>;
  resume(): Promise<void>;
  stepOver(): Promise<void>;
  stepInto(): Promise<void>;
  stepOut(): Promise<void>;
  getPausedState(): PausedDebugState | null;
  evaluateOnCallFrame(
    callFrameId: string,
    expression: string,
  ): Promise<{ readonly value: unknown; readonly type: string; readonly description?: string }>;
  reattach(): Promise<number>;
  dispose(): Promise<void>;
}

/**
 * Create a high-level CDP `Debugger` wrapper supporting script discovery, breakpoints,
 * stepping, call-frame evaluation, and breakpoint reattach restoration.
 */
export async function createDebugger(
  page: Page,
  options: { readonly cdpSessions?: WeakMap<Page, CDPSession> } = {},
): Promise<PageDebugger> {
  return createExecutionDebugger(page, options);
}

export async function createExecutionDebugger(
  page: Page,
  options: {
    readonly cdpSessions?: WeakMap<Page, CDPSession>;
    readonly onDisposeFailure?: () => void;
    readonly signal?: AbortSignal;
  },
): Promise<PageDebugger> {
  const cdp = await getCDPSession(page, options.cdpSessions);
  const scripts = new Map<string, ParsedScriptInfo>();
  const breakpoints = new Map<string, StoredBreakpoint>();
  let pausedState: PausedDebugState | null = null;

  const onScriptParsed = (event: {
    readonly scriptId: string;
    readonly url: string;
    readonly startLine: number;
    readonly endLine: number;
    readonly sourceMapURL?: string;
  }): void => {
    scripts.set(event.scriptId, {
      scriptId: event.scriptId,
      url: event.url,
      startLine: event.startLine,
      endLine: event.endLine,
      ...(event.sourceMapURL !== undefined && event.sourceMapURL.length > 0
        ? { sourceMapURL: event.sourceMapURL }
        : {}),
    });
  };

  const onPaused = (event: {
    readonly reason: string;
    readonly hitBreakpoints?: readonly string[];
    readonly callFrames: readonly {
      readonly callFrameId: string;
      readonly functionName: string;
      readonly url: string;
      readonly location: { readonly lineNumber: number; readonly columnNumber?: number };
    }[];
  }): void => {
    pausedState = {
      reason: event.reason,
      hitBreakpoints: event.hitBreakpoints ?? [],
      callFrames: event.callFrames.map((frame) => ({
        callFrameId: frame.callFrameId,
        functionName: frame.functionName || "(anonymous)",
        url: frame.url,
        lineNumber: frame.location.lineNumber,
        columnNumber: frame.location.columnNumber ?? 0,
      })),
    };
  };

  const onResumed = (): void => {
    pausedState = null;
  };

  cdp.on("Debugger.scriptParsed", onScriptParsed);
  cdp.on("Debugger.paused", onPaused);
  cdp.on("Debugger.resumed", onResumed);

  const removeListeners = (): void => {
    cdp.off("Debugger.scriptParsed", onScriptParsed);
    cdp.off("Debugger.paused", onPaused);
    cdp.off("Debugger.resumed", onResumed);
  };
  await enableHelperDomains(
    cdp,
    ["Runtime.enable", "Debugger.enable"],
    removeListeners,
    options.signal,
  );

  const applyBreakpoint = async (
    urlOrRegex: string | RegExp,
    lineNumber: number,
    bpOptions: { readonly columnNumber?: number; readonly condition?: string } = {},
  ): Promise<StoredBreakpoint> => {
    const isRegex = urlOrRegex instanceof RegExp;
    const pattern = isRegex ? urlOrRegex.source : urlOrRegex;
    const response = await cdp.send("Debugger.setBreakpointByUrl", {
      lineNumber,
      ...(isRegex ? { urlRegex: pattern } : { url: pattern }),
      ...(bpOptions.columnNumber !== undefined ? { columnNumber: bpOptions.columnNumber } : {}),
      ...(bpOptions.condition !== undefined ? { condition: bpOptions.condition } : {}),
    });
    const stored: StoredBreakpoint = {
      breakpointId: response.breakpointId,
      urlOrRegex: pattern,
      isRegex,
      lineNumber,
      ...(bpOptions.columnNumber !== undefined ? { columnNumber: bpOptions.columnNumber } : {}),
      ...(bpOptions.condition !== undefined ? { condition: bpOptions.condition } : {}),
      locationsCount: response.locations.length,
    };
    breakpoints.set(stored.breakpointId, stored);
    return stored;
  };

  return {
    listScripts(filter?: string | RegExp): readonly ParsedScriptInfo[] {
      const all = Array.from(scripts.values());
      if (filter === undefined) {
        return all;
      }
      return all.filter((item) => {
        if (typeof filter === "string") {
          return item.url.includes(filter) || item.scriptId === filter;
        }
        filter.lastIndex = 0;
        return filter.test(item.url);
      });
    },

    setBreakpoint: applyBreakpoint,

    async removeBreakpoint(breakpointId: string): Promise<void> {
      await cdp.send("Debugger.removeBreakpoint", { breakpointId });
      breakpoints.delete(breakpointId);
    },

    listBreakpoints(): readonly StoredBreakpoint[] {
      return Array.from(breakpoints.values());
    },

    async setPauseOnExceptions(state: "none" | "uncaught" | "all"): Promise<void> {
      await cdp.send("Debugger.setPauseOnExceptions", { state });
    },

    async pause(): Promise<void> {
      await cdp.send("Debugger.pause");
    },

    async resume(): Promise<void> {
      await cdp.send("Debugger.resume");
      pausedState = null;
    },

    async stepOver(): Promise<void> {
      await cdp.send("Debugger.stepOver");
    },

    async stepInto(): Promise<void> {
      await cdp.send("Debugger.stepInto");
    },

    async stepOut(): Promise<void> {
      await cdp.send("Debugger.stepOut");
    },

    getPausedState(): PausedDebugState | null {
      return pausedState;
    },

    async evaluateOnCallFrame(callFrameId: string, expression: string) {
      const res = await cdp.send("Debugger.evaluateOnCallFrame", {
        callFrameId,
        expression,
        returnByValue: true,
      });
      return {
        value: res.result.value,
        type: res.result.type,
        ...(res.result.description !== undefined ? { description: res.result.description } : {}),
      };
    },

    async reattach(): Promise<number> {
      const existing = Array.from(breakpoints.values());
      breakpoints.clear();
      await cdp.send("Runtime.enable");
      await cdp.send("Debugger.enable");
      let restored = 0;
      for (const bp of existing) {
        await applyBreakpoint(
          bp.isRegex ? new RegExp(bp.urlOrRegex) : bp.urlOrRegex,
          bp.lineNumber,
          {
            ...(bp.columnNumber !== undefined ? { columnNumber: bp.columnNumber } : {}),
            ...(bp.condition !== undefined ? { condition: bp.condition } : {}),
          },
        );
        restored += 1;
      }
      return restored;
    },

    async dispose(): Promise<void> {
      removeListeners();
      await cdp.send("Debugger.disable").catch(() => options.onDisposeFailure?.());
    },
  };
}

export interface StyleSheetInfo {
  readonly styleSheetId: string;
  readonly sourceURL: string;
  readonly origin: string;
  readonly isInline: boolean;
  readonly length: number;
}

export interface ScriptSearchMatch {
  readonly scriptId: string;
  readonly url: string;
  readonly lineNumber: number;
  readonly lineContent: string;
}

export interface PageEditor {
  listScripts(filter?: string | RegExp): readonly ParsedScriptInfo[];
  readScript(
    scriptIdOrUrl: string,
    range?: { readonly startLine?: number; readonly endLine?: number },
  ): Promise<{
    readonly scriptId: string;
    readonly url: string;
    readonly source: string;
    readonly totalLines: number;
  }>;
  searchInScripts(
    query: string,
    options?: { readonly caseSensitive?: boolean; readonly isRegex?: boolean },
  ): Promise<readonly ScriptSearchMatch[]>;
  editScript(
    scriptIdOrUrl: string,
    newSource: string,
    options?: { readonly dryRun?: boolean },
  ): Promise<{ readonly scriptId: string; readonly status: string }>;
  listStyleSheets(): readonly StyleSheetInfo[];
  readStyleSheet(styleSheetId: string): Promise<string>;
  editStyleSheet(styleSheetId: string, text: string): Promise<void>;
  dispose(): Promise<void>;
}

/**
 * Create a live in-memory CDP script and stylesheet inspector/editor.
 */
export async function createEditor(
  page: Page,
  options: { readonly cdpSessions?: WeakMap<Page, CDPSession> } = {},
): Promise<PageEditor> {
  return createExecutionEditor(page, options);
}

export async function createExecutionEditor(
  page: Page,
  options: { readonly cdpSessions?: WeakMap<Page, CDPSession>; readonly signal?: AbortSignal },
): Promise<PageEditor> {
  const cdp = await getCDPSession(page, options.cdpSessions);
  const scripts = new Map<string, ParsedScriptInfo>();
  const styleSheets = new Map<string, StyleSheetInfo>();

  const onScriptParsed = (event: {
    readonly scriptId: string;
    readonly url: string;
    readonly startLine: number;
    readonly endLine: number;
    readonly sourceMapURL?: string;
  }): void => {
    scripts.set(event.scriptId, {
      scriptId: event.scriptId,
      url: event.url,
      startLine: event.startLine,
      endLine: event.endLine,
      ...(event.sourceMapURL !== undefined && event.sourceMapURL.length > 0
        ? { sourceMapURL: event.sourceMapURL }
        : {}),
    });
  };

  const onStyleSheetAdded = (event: {
    readonly header: {
      readonly styleSheetId: string;
      readonly sourceURL: string;
      readonly origin: string;
      readonly isInline: boolean;
      readonly length: number;
    };
  }): void => {
    const h = event.header;
    styleSheets.set(h.styleSheetId, {
      styleSheetId: h.styleSheetId,
      sourceURL: h.sourceURL,
      origin: h.origin,
      isInline: h.isInline,
      length: h.length,
    });
  };

  cdp.on("Debugger.scriptParsed", onScriptParsed);
  cdp.on("CSS.styleSheetAdded", onStyleSheetAdded);

  const removeListeners = (): void => {
    cdp.off("Debugger.scriptParsed", onScriptParsed);
    cdp.off("CSS.styleSheetAdded", onStyleSheetAdded);
  };
  await enableHelperDomains(
    cdp,
    ["DOM.enable", "CSS.enable", "Debugger.enable"],
    removeListeners,
    options.signal,
  );

  const resolveScript = (scriptIdOrUrl: string): ParsedScriptInfo => {
    const byId = scripts.get(scriptIdOrUrl);
    if (byId !== undefined) {
      return byId;
    }
    for (const info of scripts.values()) {
      if (info.url === scriptIdOrUrl || (info.url.length > 0 && info.url.endsWith(scriptIdOrUrl))) {
        return info;
      }
    }
    throw new Error(`script "${scriptIdOrUrl}" not found in parsed scripts`);
  };

  return {
    listScripts(filter?: string | RegExp): readonly ParsedScriptInfo[] {
      const all = Array.from(scripts.values());
      if (filter === undefined) {
        return all;
      }
      return all.filter((item) => {
        if (typeof filter === "string") {
          return item.url.includes(filter) || item.scriptId === filter;
        }
        filter.lastIndex = 0;
        return filter.test(item.url);
      });
    },

    async readScript(
      scriptIdOrUrl: string,
      range?: { readonly startLine?: number; readonly endLine?: number },
    ) {
      const info = resolveScript(scriptIdOrUrl);
      const { scriptSource } = await cdp.send("Debugger.getScriptSource", {
        scriptId: info.scriptId,
      });
      const lines = scriptSource.split("\n");
      const start = Math.max(1, range?.startLine ?? 1);
      const end = Math.min(lines.length, range?.endLine ?? lines.length);
      return {
        scriptId: info.scriptId,
        url: info.url,
        source: lines.slice(start - 1, end).join("\n"),
        totalLines: lines.length,
      };
    },

    async searchInScripts(
      query: string,
      searchOptions: { readonly caseSensitive?: boolean; readonly isRegex?: boolean } = {},
    ): Promise<readonly ScriptSearchMatch[]> {
      const matches: ScriptSearchMatch[] = [];
      for (const info of scripts.values()) {
        try {
          const { result } = await cdp.send("Debugger.searchInContent", {
            scriptId: info.scriptId,
            query,
            ...(searchOptions.caseSensitive !== undefined
              ? { caseSensitive: searchOptions.caseSensitive }
              : {}),
            ...(searchOptions.isRegex !== undefined ? { isRegex: searchOptions.isRegex } : {}),
          });
          for (const hit of result) {
            matches.push({
              scriptId: info.scriptId,
              url: info.url,
              lineNumber: hit.lineNumber + 1,
              lineContent: hit.lineContent.trim(),
            });
          }
        } catch {
          // Skip transient/collected scripts.
        }
      }
      return matches;
    },

    async editScript(
      scriptIdOrUrl: string,
      newSource: string,
      editOptions: { readonly dryRun?: boolean } = {},
    ) {
      const info = resolveScript(scriptIdOrUrl);
      const res = await cdp.send("Debugger.setScriptSource", {
        scriptId: info.scriptId,
        scriptSource: newSource,
        ...(editOptions.dryRun !== undefined ? { dryRun: editOptions.dryRun } : {}),
      });
      return {
        scriptId: info.scriptId,
        status: res.status ?? "Ok",
      };
    },

    listStyleSheets(): readonly StyleSheetInfo[] {
      return Array.from(styleSheets.values());
    },

    async readStyleSheet(styleSheetId: string): Promise<string> {
      const { text } = await cdp.send("CSS.getStyleSheetText", { styleSheetId });
      return text;
    },

    async editStyleSheet(styleSheetId: string, text: string): Promise<void> {
      await cdp.send("CSS.setStyleSheetText", { styleSheetId, text });
    },

    async dispose(): Promise<void> {
      removeListeners();
    },
  };
}

export interface MatchedCssRuleSummary {
  readonly selector: string;
  readonly origin: string;
  readonly sourceURL?: string;
  readonly line?: number;
  readonly properties: Readonly<Record<string, string>>;
}

export interface LocatorStylesResult {
  readonly inlineStyles: Readonly<Record<string, string>>;
  readonly matchedRules: readonly MatchedCssRuleSummary[];
  readonly inheritedRulesCount: number;
  readonly computedStyles: Readonly<Record<string, string>>;
}

function resolveTargetLocator(
  page: Page,
  target: string | Locator,
  refMap?: SnapshotRefMap,
): Locator {
  if (typeof target !== "string") {
    return target;
  }
  if (refMap !== undefined && /^(@?e\d+|\[ref=e\d+\])$/i.test(target.trim())) {
    return refToLocator(page, target, refMap);
  }
  return page.locator(target).first();
}

/**
 * Inspect matched CSS rules, inline declarations, inherited count, and computed styles
 * for a locator, CSS selector, or `e1..eN` ref via CDP `CSS.getMatchedStylesForNode`.
 */
export async function getStylesForLocator(
  page: Page,
  target: string | Locator,
  options: {
    readonly cdpSessions?: WeakMap<Page, CDPSession>;
    readonly refMap?: SnapshotRefMap;
  } = {},
): Promise<LocatorStylesResult> {
  const cdp = await getCDPSession(page, options.cdpSessions);
  const locator = resolveTargetLocator(page, target, options.refMap);

  await cdp.send("DOM.enable");
  await cdp.send("CSS.enable");
  await cdp.send("DOM.getDocument", { depth: 1 });

  const probeKey = `__oxi_style_probe_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
  await locator.evaluate((el: Element, key: string) => {
    (globalThis as Record<string, unknown>)[key] = el;
  }, probeKey);

  try {
    const evalRes = await cdp.send("Runtime.evaluate", {
      expression: `globalThis[${JSON.stringify(probeKey)}]`,
      returnByValue: false,
    });
    const objectId = evalRes.result.objectId;
    if (objectId === undefined) {
      throw new Error("unable to resolve DOM element objectId for style inspection");
    }
    try {
      const { nodeId } = await cdp.send("DOM.requestNode", { objectId });
      const [matched, computed] = await Promise.all([
        cdp.send("CSS.getMatchedStylesForNode", { nodeId }),
        cdp.send("CSS.getComputedStyleForNode", { nodeId }),
      ]);

      const inlineStyles: Record<string, string> = {};
      for (const prop of matched.inlineStyle?.cssProperties ?? []) {
        if (prop.name.length > 0 && prop.value.length > 0 && prop.disabled !== true) {
          inlineStyles[prop.name] = prop.value;
        }
      }

      const matchedRules: MatchedCssRuleSummary[] = [];
      for (const ruleMatch of matched.matchedCSSRules ?? []) {
        const rule = ruleMatch.rule;
        if (rule.origin === "user-agent") {
          continue;
        }
        const properties: Record<string, string> = {};
        for (const prop of rule.style.cssProperties) {
          if (prop.name.length > 0 && prop.value.length > 0 && prop.disabled !== true) {
            properties[prop.name] = prop.value;
          }
        }
        if (Object.keys(properties).length === 0) {
          continue;
        }
        const line = rule.style.range?.startLine;
        matchedRules.push({
          selector: rule.selectorList.text,
          origin: rule.origin,
          ...(rule.styleSheetId !== undefined ? { sourceURL: rule.styleSheetId } : {}),
          ...(line !== undefined ? { line: line + 1 } : {}),
          properties,
        });
      }

      const computedStyles: Record<string, string> = {};
      for (const entry of computed.computedStyle) {
        computedStyles[entry.name] = entry.value;
      }

      return {
        inlineStyles,
        matchedRules,
        inheritedRulesCount: (matched.inherited ?? []).length,
        computedStyles,
      };
    } finally {
      await cdp.send("Runtime.releaseObject", { objectId }).catch(() => {});
    }
  } finally {
    await page
      .evaluate((key: string) => {
        delete (globalThis as Record<string, unknown>)[key];
      }, probeKey)
      .catch(() => {});
  }
}

export interface ReactComponentInfo {
  readonly found: boolean;
  readonly componentName?: string;
  readonly ownerStack: readonly string[];
  readonly props?: Readonly<Record<string, unknown>>;
  readonly source?: {
    readonly fileName: string;
    readonly lineNumber: number;
    readonly columnNumber?: number;
  };
  readonly hooksCount: number;
}

/**
 * Inspect React Fiber metadata (`__reactFiber$*` / `__reactInternalInstance$*`) for a DOM
 * element without requiring the React DevTools browser extension. Secret-named props are redacted.
 */
export async function getReactComponentInfo(
  page: Page,
  target: string | Locator,
  options: { readonly refMap?: SnapshotRefMap } = {},
): Promise<ReactComponentInfo> {
  const locator = resolveTargetLocator(page, target, options.refMap);

  return await locator.evaluate((el: Element): ReactComponentInfo => {
    const SECRET_PROP_RE = /(password|passwd|secret|token|apikey|api_key|cookie|auth|credential)/i;

    interface FiberLike {
      type?: unknown;
      elementType?: unknown;
      return?: FiberLike | null;
      memoizedProps?: Record<string, unknown> | null;
      memoizedState?: { next?: unknown } | null;
      _debugSource?: {
        fileName?: string;
        lineNumber?: number;
        columnNumber?: number;
      } | null;
    }

    const keys = Object.keys(el);
    const fiberKey = keys.find(
      (k) => k.startsWith("__reactFiber$") || k.startsWith("__reactInternalInstance$"),
    );
    if (fiberKey === undefined) {
      return { found: false, ownerStack: [], hooksCount: 0 };
    }

    const startFiber = (el as unknown as Record<string, unknown>)[fiberKey] as
      | FiberLike
      | undefined;
    if (startFiber === undefined || startFiber === null) {
      return { found: false, ownerStack: [], hooksCount: 0 };
    }

    const getComponentName = (fiber: FiberLike): string | null => {
      const t = fiber.type ?? fiber.elementType;
      if (typeof t === "function") {
        const fn = t as { displayName?: string; name?: string };
        return fn.displayName || fn.name || "AnonymousComponent";
      }
      if (typeof t === "object" && t !== null) {
        const obj = t as {
          displayName?: string;
          render?: { displayName?: string; name?: string };
          type?: { displayName?: string; name?: string };
        };
        return (
          obj.displayName ||
          obj.render?.displayName ||
          obj.render?.name ||
          obj.type?.displayName ||
          obj.type?.name ||
          null
        );
      }
      return null;
    };

    const sanitizeValue = (val: unknown, depth: number): unknown => {
      if (val === null || val === undefined) {
        return val;
      }
      if (typeof val === "string") {
        return val.length > 160 ? `${val.slice(0, 159)}…` : val;
      }
      if (typeof val === "number" || typeof val === "boolean") {
        return val;
      }
      if (typeof val === "function") {
        const fn = val as { name?: string };
        return `[Function ${fn.name || "anonymous"}]`;
      }
      if (depth >= 2) {
        return Array.isArray(val) ? `[Array(${val.length})]` : "[Object]";
      }
      if (Array.isArray(val)) {
        return val.slice(0, 10).map((item) => sanitizeValue(item, depth + 1));
      }
      if (typeof val === "object") {
        const record = val as Record<string, unknown>;
        if ("$$typeof" in record) {
          return "[ReactElement]";
        }
        const out: Record<string, unknown> = {};
        let count = 0;
        for (const [k, v] of Object.entries(record)) {
          if (count >= 12) {
            break;
          }
          out[k] = SECRET_PROP_RE.test(k) ? "[REDACTED]" : sanitizeValue(v, depth + 1);
          count += 1;
        }
        return out;
      }
      return String(val);
    };

    let primaryFiber: FiberLike | null = null;
    const ownerStack: string[] = [];
    let cursor: FiberLike | null | undefined = startFiber;
    let guard = 0;

    while (cursor !== undefined && cursor !== null && guard < 64) {
      guard += 1;
      const name = getComponentName(cursor);
      if (name !== null) {
        if (primaryFiber === null) {
          primaryFiber = cursor;
        }
        ownerStack.push(name);
      }
      cursor = cursor.return;
    }

    if (primaryFiber === null) {
      return { found: false, ownerStack: [], hooksCount: 0 };
    }

    const props: Record<string, unknown> = {};
    if (primaryFiber.memoizedProps !== null && primaryFiber.memoizedProps !== undefined) {
      for (const [k, v] of Object.entries(primaryFiber.memoizedProps)) {
        if (k === "children") {
          continue;
        }
        props[k] = SECRET_PROP_RE.test(k) ? "[REDACTED]" : sanitizeValue(v, 0);
      }
    }

    let hooksCount = 0;
    let hookCursor: { next?: unknown } | null | undefined = primaryFiber.memoizedState;
    while (hookCursor !== undefined && hookCursor !== null && hooksCount < 100) {
      hooksCount += 1;
      hookCursor = hookCursor.next as { next?: unknown } | null | undefined;
    }

    const debugSourceKey = "_debugSource";
    const dbg = primaryFiber[debugSourceKey];
    const source =
      dbg !== undefined &&
      dbg !== null &&
      typeof dbg.fileName === "string" &&
      typeof dbg.lineNumber === "number"
        ? {
            fileName: dbg.fileName,
            lineNumber: dbg.lineNumber,
            ...(typeof dbg.columnNumber === "number" ? { columnNumber: dbg.columnNumber } : {}),
          }
        : undefined;

    const componentName = ownerStack[0];
    return {
      found: true,
      ...(componentName !== undefined ? { componentName } : {}),
      ownerStack,
      props,
      ...(source !== undefined ? { source } : {}),
      hooksCount,
    };
  });
}

export interface RecordedDownload {
  readonly id: string;
  readonly suggestedFilename: string;
  readonly savedPath: string;
  readonly url: string;
  readonly timestampMs: number;
}

/**
 * Isolated session download manager saving every download strictly within the session's
 * `realpath`-contained `downloads/` directory.
 */
export class SessionDownloads {
  private readonly downloadsDir: string;
  private readonly records: RecordedDownload[] = [];
  private readonly attachedPages = new WeakSet<Page>();
  private readonly waiters: ((record: RecordedDownload) => void)[] = [];
  private counter = 0;

  constructor(downloadsDir: string) {
    mkdirSync(downloadsDir, { recursive: true });
    this.downloadsDir = downloadsDir;
  }

  async attachPage(page: Page, cdpSessions?: WeakMap<Page, CDPSession>): Promise<void> {
    if (this.attachedPages.has(page)) {
      return;
    }
    this.attachedPages.add(page);

    try {
      const cdp = await getCDPSession(page, cdpSessions);
      await cdp.send("Browser.setDownloadBehavior", {
        behavior: "allow",
        downloadPath: this.downloadsDir,
        eventsEnabled: true,
      });
    } catch {
      // Some CDP bridges restrict Browser.setDownloadBehavior; Playwright download events still work.
    }

    page.on("download", (download: Download) => {
      void this.handleDownload(download);
    });
  }

  resolveDownloadPath(rawFilename: string): string {
    const safe = sanitizeArtifactFilename(rawFilename);
    let candidate = resolveContainedArtifactPath(this.downloadsDir, safe);
    if (!existsSync(candidate)) {
      return candidate;
    }
    const parsed = parse(safe);
    for (let idx = 1; idx < 1000; idx += 1) {
      const numbered = `${parsed.name}-${idx}${parsed.ext}`;
      candidate = resolveContainedArtifactPath(this.downloadsDir, numbered);
      if (!existsSync(candidate)) {
        return candidate;
      }
    }
    return resolveContainedArtifactPath(this.downloadsDir, `${Date.now()}-${safe}`);
  }

  private async handleDownload(download: Download): Promise<void> {
    const suggested = download.suggestedFilename();
    const savedPath = this.resolveDownloadPath(suggested);
    await download.saveAs(savedPath);
    this.counter += 1;
    const record: RecordedDownload = {
      id: `dl-${this.counter}`,
      suggestedFilename: suggested,
      savedPath,
      url: scrubSensitiveText(download.url()),
      timestampMs: Date.now(),
    };
    this.records.push(record);
    while (this.waiters.length > 0) {
      const next = this.waiters.shift();
      next?.(record);
    }
  }

  list(): readonly RecordedDownload[] {
    return this.records;
  }

  async waitForDownload(
    options: { readonly timeoutMs?: number; readonly signal?: AbortSignal } = {},
  ): Promise<RecordedDownload> {
    const timeoutMs = options.timeoutMs ?? 15_000;
    options.signal?.throwIfAborted();

    return await new Promise<RecordedDownload>((resolveWait, rejectWait) => {
      const onRecord = (record: RecordedDownload): void => {
        clearTimeout(timer);
        options.signal?.removeEventListener("abort", onAbort);
        resolveWait(record);
      };

      const onAbort = (): void => {
        clearTimeout(timer);
        const idx = this.waiters.indexOf(onRecord);
        if (idx >= 0) {
          this.waiters.splice(idx, 1);
        }
        rejectWait(options.signal?.reason ?? new Error("waitForDownload aborted"));
      };

      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(onRecord);
        if (idx >= 0) {
          this.waiters.splice(idx, 1);
        }
        options.signal?.removeEventListener("abort", onAbort);
        rejectWait(new Error(`timed out waiting for download after ${timeoutMs}ms`));
      }, timeoutMs);

      this.waiters.push(onRecord);
      options.signal?.addEventListener("abort", onAbort, { once: true });
    });
  }
}

const DAEMON_CONTROL_REQUEST_LIMIT_BYTES = 64 * 1024;
const DAEMON_CONTROL_REPLY_LIMIT_BYTES = 1024 * 1024;
const DEFAULT_DAEMON_CONTROL_TIMEOUT_MS = 45_000;
const MAX_DAEMON_CONTROL_TIMEOUT_MS = 120_000;
const HANDOFF_CARD_CLEANUP_TIMEOUT_MS = 500;

export interface DaemonControlTarget {
  readonly device: string;
  readonly browser: string;
  readonly profile: string;
}

export interface DaemonSessionBridgeOptions {
  /** Absolute path to the daemon's private `AF_UNIX` control socket (`daemon.sock`). */
  readonly controlSocketPath: string;
  /** Active daemon session identifier. */
  readonly sessionId: string;
  /** 64-character SHA-256 hex recovery digest proving session ownership (never logged). */
  readonly recoveryDigest: string;
  /**
   * Optional explicit target (`device`, `browser`, `profile`).
   * When omitted, resolved automatically via `session_ownership` on the daemon control socket.
   */
  readonly target?: DaemonControlTarget;
  /** Optional default agent identifier associated with the executor session. */
  readonly agentId?: string;
  /** Optional default task identifier associated with the executor session. */
  readonly taskId?: string;
  /** Per-RPC control timeout in milliseconds (default 45_000). */
  readonly timeoutMs?: number;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function hasControlOrWhitespace(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function sanitizeBridgeErrorMessage(message: string, recoveryDigest: string): string {
  let redacted = message;
  if (recoveryDigest.length > 0) {
    redacted = redacted
      .replaceAll(recoveryDigest, "[REDACTED_DIGEST]")
      .replaceAll(recoveryDigest.toLowerCase(), "[REDACTED_DIGEST]")
      .replaceAll(recoveryDigest.toUpperCase(), "[REDACTED_DIGEST]");
  }
  return scrubSensitiveText(redacted);
}

function validateControlSocketPathSyntax(socketPath: string): string {
  if (socketPath.length === 0 || socketPath.includes("\0")) {
    throw new Error("invalid daemon control socket path");
  }
  const byteLength = Buffer.byteLength(socketPath, "utf8");
  if (byteLength > MAX_UNIX_SOCKET_PATH_BYTES) {
    throw new Error(
      `daemon control socket path exceeds portable sun_path limit (${byteLength} > ${MAX_UNIX_SOCKET_PATH_BYTES} bytes)`,
    );
  }
  return socketPath;
}

function validateNonEmptyIdentifier(value: string, label: string): string {
  if (value.length === 0 || value.length > 128 || hasControlOrWhitespace(value)) {
    throw new Error(`invalid ${label}: must be 1..=128 non-whitespace characters`);
  }
  return value;
}

function validateRecoveryDigest(digest: string): string {
  if (!/^[0-9a-fA-F]{64}$/.test(digest)) {
    throw new Error("invalid recovery digest: expected 64-character SHA-256 hex digest");
  }
  return digest;
}

function validateDaemonTarget(target: DaemonControlTarget): DaemonControlTarget {
  for (const [field, value] of [
    ["device", target.device],
    ["browser", target.browser],
    ["profile", target.profile],
  ] as const) {
    if (value.length === 0 || value.length > 128 || hasControlChar(value)) {
      throw new Error(`invalid daemon target ${field}`);
    }
  }
  return {
    device: target.device,
    browser: target.browser,
    profile: target.profile,
  };
}

function formatDaemonRefusal(
  operation: string,
  reply: Record<string, unknown>,
  recoveryDigest: string,
): Error {
  const code = typeof reply.code === "string" ? reply.code : "unknown";
  let detail = "";
  if (typeof reply.reason === "string" && reply.reason.length > 0) {
    detail = reply.reason;
  } else if (typeof reply.detail === "string" && reply.detail.length > 0) {
    detail = reply.detail;
  } else if (typeof reply.group_id === "string" && reply.group_id.length > 0) {
    detail = `group ${reply.group_id}`;
  } else if (typeof reply.device === "string" && reply.device.length > 0) {
    detail = `device ${reply.device}`;
  } else if (typeof reply.method === "string" && reply.method.length > 0) {
    detail = `method ${reply.method}`;
  } else if (typeof reply.surviving_tabs === "number") {
    detail = `${reply.surviving_tabs} surviving tab(s)`;
  } else if (typeof reply.timeout_ms === "number") {
    detail = `timed out after ${reply.timeout_ms}ms`;
  }
  const raw =
    detail.length > 0
      ? `daemon refused ${operation} (${code}): ${detail}`
      : `daemon refused ${operation} (${code})`;
  return new Error(sanitizeBridgeErrorMessage(raw, recoveryDigest));
}

function sendDaemonControlRpc(
  controlSocketPath: string,
  payload: Record<string, unknown>,
  timeoutMs: number,
  recoveryDigest: string,
): Promise<Record<string, unknown>> {
  const validatedPath = validateUnixSocketPath(controlSocketPath);
  const wireLine = `${JSON.stringify(payload)}\n`;
  const requestBytes = Buffer.byteLength(wireLine, "utf8");
  if (requestBytes > DAEMON_CONTROL_REQUEST_LIMIT_BYTES) {
    return Promise.reject(
      new Error(
        `daemon control request exceeds ${DAEMON_CONTROL_REQUEST_LIMIT_BYTES}-byte limit (${requestBytes} bytes)`,
      ),
    );
  }

  return new Promise<Record<string, unknown>>((resolveRpc, rejectRpc) => {
    let settled = false;
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    const socket = createConnection({ path: validatedPath });

    const finishOk = (reply: Record<string, unknown>): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      if (!socket.destroyed) {
        socket.destroy();
      }
      resolveRpc(reply);
    };

    const finishErr = (error: unknown): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      if (!socket.destroyed) {
        socket.destroy();
      }
      const rawMessage = error instanceof Error ? error.message : String(error);
      rejectRpc(new Error(sanitizeBridgeErrorMessage(rawMessage, recoveryDigest)));
    };

    const timer = setTimeout(() => {
      finishErr(new Error(`daemon control request timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    socket.on("connect", () => {
      socket.write(wireLine);
    });

    socket.on("data", (chunk: Buffer) => {
      if (settled) {
        return;
      }
      const newlineIndex = chunk.indexOf(0x0a);
      if (newlineIndex === -1) {
        totalBytes += chunk.length;
        if (totalBytes > DAEMON_CONTROL_REPLY_LIMIT_BYTES) {
          finishErr(
            new Error(
              `daemon control response exceeds ${DAEMON_CONTROL_REPLY_LIMIT_BYTES}-byte limit`,
            ),
          );
          return;
        }
        chunks.push(chunk);
        return;
      }

      if (totalBytes + newlineIndex + 1 > DAEMON_CONTROL_REPLY_LIMIT_BYTES) {
        finishErr(
          new Error(
            `daemon control response exceeds ${DAEMON_CONTROL_REPLY_LIMIT_BYTES}-byte limit`,
          ),
        );
        return;
      }
      chunks.push(chunk.subarray(0, newlineIndex));
      const lineBuffer =
        chunks.length === 1 ? (chunks[0] ?? Buffer.alloc(0)) : Buffer.concat(chunks);
      const lineText = lineBuffer.toString("utf8").replace(/\r$/, "");
      try {
        const parsed: unknown = JSON.parse(lineText);
        if (!isPlainRecord(parsed)) {
          finishErr(new Error("daemon control reply must be a JSON object"));
          return;
        }
        finishOk(parsed);
      } catch (parseError) {
        finishErr(parseError);
      }
    });

    socket.on("error", (err) => {
      finishErr(err);
    });

    socket.on("close", () => {
      if (!settled) {
        finishErr(new Error("daemon control socket closed before sending a reply"));
      }
    });
  });
}

/**
 * Create a real `AF_UNIX` daemon-backed `SessionBridge` that invokes the local daemon's
 * `Request::CloseSession` control protocol (`keep_tabs: true` on `handoff()`, or
 * `keep_tabs: request.keepTabOpen` on `releasePage()`).
 *
 * Keeps browser credentials strictly blind and never logs or echoes `recoveryDigest`.
 */
export function createDaemonSessionBridge(options: DaemonSessionBridgeOptions): SessionBridge {
  const controlSocketPath = validateControlSocketPathSyntax(options.controlSocketPath);
  const sessionId = validateNonEmptyIdentifier(options.sessionId, "session_id");
  const recoveryDigest = validateRecoveryDigest(options.recoveryDigest);
  if (options.agentId !== undefined) {
    validateNonEmptyIdentifier(options.agentId, "agent_id");
  }
  if (options.taskId !== undefined) {
    validateNonEmptyIdentifier(options.taskId, "task_id");
  }
  const defaultTimeoutMs =
    options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.min(Math.max(50, Math.round(options.timeoutMs)), MAX_DAEMON_CONTROL_TIMEOUT_MS)
      : DEFAULT_DAEMON_CONTROL_TIMEOUT_MS;

  let cachedTarget: DaemonControlTarget | null =
    options.target !== undefined ? validateDaemonTarget(options.target) : null;

  const resolveTarget = async (timeoutMs: number): Promise<DaemonControlTarget> => {
    if (cachedTarget !== null) {
      return cachedTarget;
    }
    const reply = await sendDaemonControlRpc(
      controlSocketPath,
      {
        type: "session_ownership",
        session_id: sessionId,
      },
      timeoutMs,
      recoveryDigest,
    );
    if (reply.type === "refused") {
      throw formatDaemonRefusal("sessionOwnership", reply, recoveryDigest);
    }
    if (
      reply.type !== "ownership" ||
      !isPlainRecord(reply.session) ||
      !isPlainRecord(reply.session.target)
    ) {
      throw new Error("unexpected daemon reply to session_ownership");
    }
    const rawTarget = reply.session.target;
    if (
      typeof rawTarget.device !== "string" ||
      typeof rawTarget.browser !== "string" ||
      typeof rawTarget.profile !== "string"
    ) {
      throw new Error("daemon session_ownership reply had an invalid target");
    }
    cachedTarget = validateDaemonTarget({
      device: rawTarget.device,
      browser: rawTarget.browser,
      profile: rawTarget.profile,
    });
    return cachedTarget;
  };

  const sendCloseSession = async (
    keepTabs: boolean,
    timeoutMs: number,
    operation: "handoff" | "releasePage",
  ): Promise<void> => {
    const target = await resolveTarget(timeoutMs);
    const reply = await sendDaemonControlRpc(
      controlSocketPath,
      {
        type: "close_session",
        target,
        session_id: sessionId,
        recovery_digest: recoveryDigest,
        keep_tabs: keepTabs,
      },
      timeoutMs,
      recoveryDigest,
    );
    if (reply.type === "refused") {
      throw formatDaemonRefusal(operation, reply, recoveryDigest);
    }
    if (reply.type !== "session_closed") {
      throw new Error(`unexpected daemon reply to ${operation}`);
    }
    if (typeof reply.surviving_tabs !== "number" || reply.surviving_tabs !== 0) {
      throw new Error(
        `daemon ${operation} reported unconfirmed cleanup (${String(reply.surviving_tabs)} surviving tabs)`,
      );
    }
  };

  return {
    async releasePage(request: ReleasePageRequest): Promise<ReleasePageResult> {
      await sendCloseSession(request.keepTabOpen, defaultTimeoutMs, "releasePage");
      const scrubbedReason =
        request.reason !== undefined ? scrubSensitiveText(request.reason) : undefined;
      return {
        released: true,
        keepTabOpen: request.keepTabOpen,
        ...(scrubbedReason !== undefined ? { reason: scrubbedReason } : {}),
      };
    },

    async handoff(request: HandoffRequest): Promise<HandoffResult> {
      const startedAt = performance.now();
      const effectiveTimeoutMs =
        Number.isFinite(request.timeoutMs) && request.timeoutMs > 0
          ? Math.min(Math.max(50, Math.round(request.timeoutMs)), MAX_DAEMON_CONTROL_TIMEOUT_MS)
          : defaultTimeoutMs;
      await sendCloseSession(true, effectiveTimeoutMs, "handoff");
      return {
        status: "requested",
        reason: scrubSensitiveText(request.reason),
        elapsedMs: Math.max(0, Math.round((performance.now() - startedAt) * 100) / 100),
      };
    },
  };
}

async function settleWithin(task: Promise<unknown>, timeoutMs: number): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, timeoutMs);
    timer.unref?.();
  });
  try {
    await Promise.race([task.catch(() => {}), timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export interface ReleasePageOptions {
  readonly page?: Page;
  readonly reason?: string;
  readonly keepTabOpen?: boolean;
}

/**
 * Request the host bridge to release an agent-owned page cleanly (optionally keeping the tab open
 * for the owner without touching unverified user tabs).
 */
export async function releasePage(
  session: ExecutorSession,
  options: ReleasePageOptions = {},
): Promise<ReleasePageResult> {
  const page = options.page ?? session.activePage;
  const keepTabOpen = options.keepTabOpen ?? true;
  const scrubbedReason =
    options.reason !== undefined ? scrubSensitiveText(options.reason) : undefined;
  const result = await session.bridge.releasePage({
    ...(page !== null ? { targetUrl: scrubSensitiveText(page.url()) } : {}),
    ...(scrubbedReason !== undefined ? { reason: scrubbedReason } : {}),
    keepTabOpen,
  });
  if (result.released && !keepTabOpen && page !== null && !page.isClosed()) {
    await page.close().catch(() => {});
  }
  return result;
}

export interface HandoffOptions {
  readonly reason: string;
  readonly instructions?: string;
  readonly timeoutMs?: number;
  readonly notifyOwner?: boolean;
  readonly page?: Page;
  /** Render a non-focus-stealing CSP/Trusted-Types-safe in-page handoff card (default true). */
  readonly showCard?: boolean;
}

const HANDOFF_CARD_CSS = [
  '[data-oxi-handoff-card="1"] {',
  "  position: fixed !important;",
  "  right: 16px !important;",
  "  bottom: 16px !important;",
  "  max-width: 360px !important;",
  "  z-index: 2147483647 !important;",
  "  background: #0f172a !important;",
  "  color: #f8fafc !important;",
  "  border: 1px solid #38bdf8 !important;",
  "  border-radius: 10px !important;",
  "  padding: 12px 14px !important;",
  "  font: 500 13px/1.45 system-ui, -apple-system, sans-serif !important;",
  "  box-shadow: 0 10px 28px rgba(15, 23, 42, 0.45) !important;",
  "  pointer-events: auto !important;",
  "}",
  '[data-oxi-handoff-title="1"] {',
  "  font-weight: 700 !important;",
  "  color: #38bdf8 !important;",
  "  margin-bottom: 4px !important;",
  "}",
].join("\n");

/**
 * Request explicit human handoff (e.g. login, 2FA, or human verification — never bypassing
 * access or anti-bot controls), rendering an optional non-focus-stealing CSP/Trusted-Types-safe
 * in-page handoff card while awaiting the host bridge response.
 */
export async function handoff(
  session: ExecutorSession,
  options: HandoffOptions,
): Promise<HandoffResult> {
  const page = options.page ?? session.activePage;
  const showCard = options.showCard !== false && page !== null && !page.isClosed();
  const scrubbedReason = scrubSensitiveText(options.reason);
  const scrubbedInstructions =
    options.instructions !== undefined ? scrubSensitiveText(options.instructions) : undefined;
  let cdp: CDPSession | null = null;
  let styleSheetId: string | null = null;

  if (showCard && page !== null) {
    try {
      cdp = await getCDPSession(page, session.cdpSessions);
      await cdp.send("DOM.enable");
      await cdp.send("CSS.enable");
      const ft = await cdp.send("Page.getFrameTree");
      const created = await cdp.send("CSS.createStyleSheet", { frameId: ft.frameTree.frame.id });
      styleSheetId = created.styleSheetId;
      await cdp.send("CSS.setStyleSheetText", { styleSheetId, text: HANDOFF_CARD_CSS });
      await page.evaluate(
        ({ reason, instructions }: { readonly reason: string; readonly instructions: string }) => {
          document.querySelector('[data-oxi-handoff-card="1"]')?.remove();
          const card = document.createElement("aside");
          card.setAttribute("data-oxi-handoff-card", "1");
          card.setAttribute("role", "status");
          card.setAttribute("aria-live", "polite");
          const title = document.createElement("div");
          title.setAttribute("data-oxi-handoff-title", "1");
          title.textContent = "Human verification requested";
          const body = document.createElement("div");
          body.textContent = instructions.length > 0 ? `${reason} — ${instructions}` : reason;
          card.appendChild(title);
          card.appendChild(body);
          (document.body ?? document.documentElement).appendChild(card);
        },
        { reason: scrubbedReason, instructions: scrubbedInstructions ?? "" },
      );
    } catch {
      // Card rendering is best-effort; bridge notification still proceeds.
    }
  }

  try {
    return await session.bridge.handoff({
      reason: scrubbedReason,
      ...(scrubbedInstructions !== undefined ? { instructions: scrubbedInstructions } : {}),
      ...(page !== null && !page.isClosed() ? { targetUrl: scrubSensitiveText(page.url()) } : {}),
      timeoutMs: options.timeoutMs ?? 120_000,
      notifyOwner: options.notifyOwner ?? true,
    });
  } finally {
    if (showCard && page !== null && !page.isClosed()) {
      await settleWithin(
        page.evaluate(() => {
          document.querySelector('[data-oxi-handoff-card="1"]')?.remove();
        }),
        HANDOFF_CARD_CLEANUP_TIMEOUT_MS,
      );
    }
    if (cdp !== null && styleSheetId !== null) {
      await settleWithin(
        cdp.send("CSS.setStyleSheetText", { styleSheetId, text: "" }),
        HANDOFF_CARD_CLEANUP_TIMEOUT_MS,
      );
    }
  }
}
