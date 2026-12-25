// SPDX-License-Identifier: Apache-2.0

import type { CDPSession, Frame, Locator, Page } from "playwright-core";
import { getCDPSession } from "./devtools.ts";

export interface RawAxValue {
  readonly type?: string;
  readonly value?: unknown;
}

export interface RawAxProperty {
  readonly name: string;
  readonly value: RawAxValue;
}

export interface RawAxNode {
  readonly nodeId: string;
  readonly ignored?: boolean;
  readonly role?: RawAxValue;
  readonly name?: RawAxValue;
  readonly description?: RawAxValue;
  readonly value?: RawAxValue;
  readonly properties?: readonly RawAxProperty[];
  readonly childIds?: readonly string[];
  readonly parentId?: string;
  readonly backendDOMNodeId?: number;
  readonly frameId?: string;
}

export interface RawDomNode {
  readonly nodeId: number;
  readonly parentId?: number;
  readonly backendNodeId: number;
  readonly nodeType: number;
  readonly nodeName: string;
  readonly localName?: string;
  readonly nodeValue?: string;
  readonly attributes?: readonly string[];
  readonly shadowRootType?: string;
  readonly shadowRoots?: readonly RawDomNode[];
  readonly contentDocument?: RawDomNode;
  readonly frameId?: string;
}

export interface DomNodeMeta {
  readonly backendNodeId: number;
  readonly tagName: string;
  readonly id?: string;
  readonly testId?: string;
  readonly attributes: Readonly<Record<string, string>>;
  readonly inShadowDom: boolean;
  readonly frameId?: string;
  readonly cssSelector?: string;
  readonly isUniqueId: boolean;
  readonly isUniqueTestId: boolean;
}

export interface SnapshotRefTarget {
  readonly ref: string;
  readonly role: string;
  readonly name: string;
  readonly backendDOMNodeId?: number;
  readonly frameId?: string;
  readonly frameUrl?: string;
  readonly frameName?: string;
  readonly tagName?: string;
  readonly id?: string;
  readonly testId?: string;
  readonly isUniqueId: boolean;
  readonly isUniqueTestId: boolean;
  readonly cssSelector?: string;
  readonly inShadowDom: boolean;
  readonly nthIndex: number;
}

export type SnapshotRefMap = ReadonlyMap<string, SnapshotRefTarget>;

export interface SnapshotFormatOptions {
  readonly outline?: boolean;
  readonly interactiveOnly?: boolean;
  readonly search?: string | RegExp;
  readonly contextLines?: number;
  readonly frameUrl?: string;
  readonly frameName?: string;
  readonly maxDepth?: number;
}

export interface SnapshotOptions extends SnapshotFormatOptions {
  /** Compare against a previously captured snapshot string and emit smart diff when smaller. */
  readonly previousSnapshot?: string;
  /** Optional CDP session cache shared across executor helpers. */
  readonly cdpSessions?: WeakMap<Page, CDPSession>;
  /** Optional abort signal from AsyncLocalStorage execution scope. */
  readonly signal?: AbortSignal;
}

export interface SmartDiffResult {
  readonly kind: "unchanged" | "diff" | "full";
  readonly text: string;
  readonly changedRatio: number;
  readonly addedLines: number;
  readonly removedLines: number;
}

export interface SnapshotResult {
  /** Final formatted text (or smart diff if `previousSnapshot` was provided). */
  readonly text: string;
  /** Always contains the full formatted snapshot text before diffing. */
  readonly fullText: string;
  /** Ref map resolving `e1..eN` to DOM/ARIA/frame locator metadata. */
  readonly refs: SnapshotRefMap;
  /** Number of assigned interactive refs. */
  readonly refCount: number;
  /** Approximate token count (`ceil(text.length / 4)`). */
  readonly approxTokens: number;
  /** Diff summary when `previousSnapshot` was supplied. */
  readonly diff?: SmartDiffResult;
  /** Number of frames included (main frame + stitched child/OOPIF frames). */
  readonly frameCount: number;
  /** Number of interactive/named elements resolved inside Shadow DOM. */
  readonly shadowElementCount: number;
}

const INTERACTIVE_ROLES = new Set<string>([
  "button",
  "link",
  "textbox",
  "searchbox",
  "combobox",
  "listbox",
  "option",
  "checkbox",
  "radio",
  "switch",
  "slider",
  "spinbutton",
  "tab",
  "menuitem",
  "menuitemcheckbox",
  "menuitemradio",
  "treeitem",
]);

const LANDMARK_ROLES = new Set<string>([
  "banner",
  "navigation",
  "main",
  "complementary",
  "contentinfo",
  "form",
  "region",
  "search",
  "dialog",
  "alertdialog",
  "application",
]);

const WRAPPER_ROLES = new Set<string>([
  "generic",
  "none",
  "presentation",
  "inlinetextbox",
  "linebreak",
  "layouttable",
  "layouttablerow",
  "layouttablecell",
  "paragraph",
  "section",
  "div",
]);

const LIVE_REGION_ROLES = new Set<string>(["alert", "status", "log"]);

const OUTLINE_KEEP_ROLES = new Set<string>([
  ...LANDMARK_ROLES,
  ...LIVE_REGION_ROLES,
  "document",
  "rootwebarea",
  "heading",
  "iframe",
  "table",
  "tablist",
  "toolbar",
  "menu",
]);

type PlaywrightAriaRole = Parameters<Page["getByRole"]>[0];

const PLAYWRIGHT_ROLES = new Set<PlaywrightAriaRole>([
  "alert",
  "alertdialog",
  "application",
  "article",
  "banner",
  "blockquote",
  "button",
  "caption",
  "cell",
  "checkbox",
  "code",
  "columnheader",
  "combobox",
  "complementary",
  "contentinfo",
  "definition",
  "deletion",
  "dialog",
  "directory",
  "document",
  "emphasis",
  "feed",
  "figure",
  "form",
  "generic",
  "grid",
  "gridcell",
  "group",
  "heading",
  "img",
  "insertion",
  "link",
  "list",
  "listbox",
  "listitem",
  "log",
  "main",
  "marquee",
  "math",
  "meter",
  "menu",
  "menubar",
  "menuitem",
  "menuitemcheckbox",
  "menuitemradio",
  "navigation",
  "none",
  "note",
  "option",
  "paragraph",
  "presentation",
  "progressbar",
  "radio",
  "radiogroup",
  "region",
  "row",
  "rowgroup",
  "rowheader",
  "scrollbar",
  "search",
  "searchbox",
  "separator",
  "slider",
  "spinbutton",
  "status",
  "strong",
  "subscript",
  "superscript",
  "switch",
  "tab",
  "table",
  "tablist",
  "tabpanel",
  "term",
  "textbox",
  "time",
  "timer",
  "toolbar",
  "tooltip",
  "tree",
  "treegrid",
  "treeitem",
]);

function asPlaywrightAriaRole(role: string): PlaywrightAriaRole | null {
  const lower = role.toLowerCase() as PlaywrightAriaRole;
  return PLAYWRIGHT_ROLES.has(lower) ? lower : null;
}

function escapeCssAttributeValue(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll('"', '\\"');
}

function escapeCssIdentifier(value: string): string {
  return value.replace(/([^a-zA-Z0-9_-])/g, "\\$1");
}

function parseAttributes(raw: readonly string[] | undefined): Record<string, string> {
  const attrs: Record<string, string> = {};
  if (raw === undefined) {
    return attrs;
  }
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const k = raw[i];
    const v = raw[i + 1];
    if (k !== undefined && v !== undefined) {
      attrs[k] = v;
    }
  }
  return attrs;
}

/**
 * Index flattened CDP DOM nodes (`DOM.getFlattenedDocument({ depth: -1, pierce: true })`)
 * by `backendNodeId`, tracking Shadow DOM ancestry, frame IDs, and stable CSS selectors.
 */
export function buildDomMetadataIndex(nodes: readonly RawDomNode[]): Map<number, DomNodeMeta> {
  const byNodeId = new Map<number, RawDomNode>();
  const shadowParentMap = new Map<number, number>();
  const idCounts = new Map<string, number>();
  const testIdCounts = new Map<string, number>();

  for (const node of nodes) {
    byNodeId.set(node.nodeId, node);
    if (node.shadowRoots !== undefined) {
      for (const sr of node.shadowRoots) {
        shadowParentMap.set(sr.nodeId, node.nodeId);
        byNodeId.set(sr.nodeId, sr);
      }
    }
    const attrs = parseAttributes(node.attributes);
    const id = attrs.id?.trim();
    if (id !== undefined && id.length > 0) {
      idCounts.set(id, (idCounts.get(id) ?? 0) + 1);
    }
    const testId = attrs["data-testid"]?.trim();
    if (testId !== undefined && testId.length > 0) {
      testIdCounts.set(testId, (testIdCounts.get(testId) ?? 0) + 1);
    }
  }

  const shadowCache = new Map<number, boolean>();
  const isNodeInShadowDom = (nodeId: number): boolean => {
    const cached = shadowCache.get(nodeId);
    if (cached !== undefined) {
      return cached;
    }
    const visited = new Set<number>();
    let cursor: number | undefined = nodeId;
    let inShadow = false;
    while (cursor !== undefined && !visited.has(cursor)) {
      visited.add(cursor);
      const current = byNodeId.get(cursor);
      if (current === undefined) {
        break;
      }
      if (current.shadowRootType !== undefined) {
        inShadow = true;
        break;
      }
      cursor = current.parentId ?? shadowParentMap.get(cursor);
    }
    shadowCache.set(nodeId, inShadow);
    return inShadow;
  };

  const buildLocalSelector = (
    node: RawDomNode,
    attrs: Record<string, string>,
  ): string | undefined => {
    const tag = (node.localName ?? node.nodeName).toLowerCase();
    if (tag.length === 0 || tag.startsWith("#")) {
      return undefined;
    }
    const testId = attrs["data-testid"]?.trim();
    if (testId !== undefined && testId.length > 0) {
      return `[data-testid="${escapeCssAttributeValue(testId)}"]`;
    }
    const id = attrs.id?.trim();
    if (id !== undefined && id.length > 0 && (idCounts.get(id) ?? 0) === 1) {
      return `#${escapeCssIdentifier(id)}`;
    }
    const nameAttr = attrs.name?.trim();
    if (nameAttr !== undefined && nameAttr.length > 0) {
      return `${tag}[name="${escapeCssAttributeValue(nameAttr)}"]`;
    }
    const ariaLabel = attrs["aria-label"]?.trim();
    if (ariaLabel !== undefined && ariaLabel.length > 0) {
      return `${tag}[aria-label="${escapeCssAttributeValue(ariaLabel)}"]`;
    }
    const typeAttr = attrs.type?.trim();
    if (typeAttr !== undefined && typeAttr.length > 0) {
      return `${tag}[type="${escapeCssAttributeValue(typeAttr)}"]`;
    }
    return tag;
  };

  const buildChainSelector = (node: RawDomNode): string | undefined => {
    const parts: string[] = [];
    const visited = new Set<number>();
    let cursor: RawDomNode | undefined = node;
    let steps = 0;

    while (cursor !== undefined && !visited.has(cursor.nodeId) && steps < 6) {
      visited.add(cursor.nodeId);
      if (cursor.nodeType === 1) {
        const attrs = parseAttributes(cursor.attributes);
        const seg = buildLocalSelector(cursor, attrs);
        if (seg !== undefined) {
          parts.unshift(seg);
          if (seg.startsWith("#") || seg.startsWith("[data-testid=")) {
            break;
          }
          steps += 1;
        }
      }
      const parentId: number | undefined = cursor.parentId ?? shadowParentMap.get(cursor.nodeId);
      cursor = parentId !== undefined ? byNodeId.get(parentId) : undefined;
      if (cursor?.nodeType === 9) {
        break;
      }
    }
    return parts.length > 0 ? parts.join(" ") : undefined;
  };

  const index = new Map<number, DomNodeMeta>();
  for (const node of nodes) {
    if (node.nodeType !== 1) {
      continue;
    }
    const attrs = parseAttributes(node.attributes);
    const id = attrs.id?.trim();
    const testId = attrs["data-testid"]?.trim();
    const cssSelector = buildChainSelector(node);
    const meta: DomNodeMeta = {
      backendNodeId: node.backendNodeId,
      tagName: (node.localName ?? node.nodeName).toLowerCase(),
      attributes: attrs,
      inShadowDom: isNodeInShadowDom(node.nodeId),
      isUniqueId: id !== undefined && id.length > 0 && (idCounts.get(id) ?? 0) === 1,
      isUniqueTestId:
        testId !== undefined && testId.length > 0 && (testIdCounts.get(testId) ?? 0) === 1,
      ...(id !== undefined && id.length > 0 ? { id } : {}),
      ...(testId !== undefined && testId.length > 0 ? { testId } : {}),
      ...(node.frameId !== undefined ? { frameId: node.frameId } : {}),
      ...(cssSelector !== undefined ? { cssSelector } : {}),
    };
    index.set(node.backendNodeId, meta);
  }
  return index;
}

function readAxString(val: RawAxValue | undefined): string {
  if (val === undefined || val.value === undefined || val.value === null) {
    return "";
  }
  if (typeof val.value === "string") {
    return val.value;
  }
  if (typeof val.value === "number" || typeof val.value === "boolean") {
    return String(val.value);
  }
  return "";
}

function collapseInlineWhitespace(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

function truncateText(text: string, maxLen: number): string {
  if (text.length <= maxLen) {
    return text;
  }
  return `${text.slice(0, Math.max(0, maxLen - 1))}…`;
}

function getPropertyValue(node: RawAxNode, propName: string): unknown {
  const props = node.properties;
  if (props === undefined) {
    return undefined;
  }
  for (const prop of props) {
    if (prop.name === propName) {
      return prop.value.value;
    }
  }
  return undefined;
}

interface FormattedNodeSpec {
  readonly role: string;
  readonly rawRole: string;
  readonly name: string;
  readonly valueText: string;
  readonly annotations: string[];
  readonly isInteractive: boolean;
  readonly isLandmark: boolean;
  readonly isWrapper: boolean;
  readonly domMeta: DomNodeMeta | undefined;
}

function analyzeAxNode(
  node: RawAxNode,
  domIndex: ReadonlyMap<number, DomNodeMeta>,
): FormattedNodeSpec {
  const rawRole = readAxString(node.role) || "generic";
  const roleLower = rawRole.toLowerCase();
  const normalizedRole =
    roleLower === "rootwebarea"
      ? "document"
      : roleLower === "statictext"
        ? "text"
        : roleLower === "image"
          ? "img"
          : roleLower;

  const domMeta =
    node.backendDOMNodeId !== undefined ? domIndex.get(node.backendDOMNodeId) : undefined;
  const name = collapseInlineWhitespace(readAxString(node.name));
  const rawVal = readAxString(node.value);
  const inputType = domMeta?.attributes.type?.toLowerCase();
  const valueText =
    inputType === "password" && rawVal.length > 0
      ? "[REDACTED_PASSWORD]"
      : truncateText(collapseInlineWhitespace(rawVal), 120);

  const annotations: string[] = [];
  const level = getPropertyValue(node, "level");
  if (typeof level === "number" && normalizedRole === "heading") {
    annotations.push(`level=${level}`);
  }
  const checked = getPropertyValue(node, "checked");
  if (checked === true || checked === "true") {
    annotations.push("checked");
  } else if (checked === "mixed") {
    annotations.push("checked=mixed");
  }
  const expanded = getPropertyValue(node, "expanded");
  if (expanded === true) {
    annotations.push("expanded");
  } else if (expanded === false) {
    annotations.push("collapsed");
  }
  const selected = getPropertyValue(node, "selected");
  if (selected === true) {
    annotations.push("selected");
  }
  const pressed = getPropertyValue(node, "pressed");
  if (pressed === true || pressed === "true") {
    annotations.push("pressed");
  } else if (pressed === "mixed") {
    annotations.push("pressed=mixed");
  }
  const disabled = getPropertyValue(node, "disabled");
  if (disabled === true) {
    annotations.push("disabled");
  }
  const required = getPropertyValue(node, "required");
  if (required === true) {
    annotations.push("required");
  }
  const invalid = getPropertyValue(node, "invalid");
  if (invalid === true || (typeof invalid === "string" && invalid !== "false")) {
    annotations.push("invalid");
  }
  const urlProp = getPropertyValue(node, "url");
  if (typeof urlProp === "string" && urlProp.length > 0 && normalizedRole === "link") {
    annotations.push(`url=${truncateText(urlProp, 80)}`);
  }

  const focusable = getPropertyValue(node, "focusable") === true;
  const editable = getPropertyValue(node, "editable");
  const isInteractive =
    INTERACTIVE_ROLES.has(normalizedRole) ||
    (editable !== undefined && editable !== false && editable !== "false") ||
    (focusable && (normalizedRole === "gridcell" || normalizedRole === "cell"));

  const isLandmark = LANDMARK_ROLES.has(normalizedRole);
  const isWrapper =
    !isInteractive &&
    !isLandmark &&
    (WRAPPER_ROLES.has(roleLower) ||
      ((roleLower === "group" || roleLower === "genericcontainer") &&
        name.length === 0 &&
        annotations.length === 0));

  return {
    role: normalizedRole,
    rawRole,
    name,
    valueText,
    annotations,
    isInteractive,
    isLandmark,
    isWrapper,
    domMeta,
  };
}

export interface StitchedAxFrame {
  readonly frameId?: string;
  readonly frameUrl?: string;
  readonly frameName?: string;
  readonly axNodes: readonly RawAxNode[];
  readonly domNodes: readonly RawDomNode[];
}

interface BuildState {
  refCounter: number;
  readonly refs: Map<string, SnapshotRefTarget>;
  readonly roleNameCounts: Map<string, number>;
  shadowElementCount: number;
}

/**
 * Format one or more CDP AX + flattened DOM trees into a compact, token-efficient ARIA snapshot
 * supporting wrapper flattening, `outline`, `interactiveOnly`, Shadow DOM, iframes, and `search`.
 */
export function formatAccessibilitySnapshot(
  axNodes: readonly RawAxNode[],
  domNodes: readonly RawDomNode[] = [],
  options: SnapshotFormatOptions = {},
  childFrames: readonly StitchedAxFrame[] = [],
): SnapshotResult {
  const buildState: BuildState = {
    refCounter: 0,
    refs: new Map<string, SnapshotRefTarget>(),
    roleNameCounts: new Map<string, number>(),
    shadowElementCount: 0,
  };

  const lines: string[] = [];
  const mainDomIndex = buildDomMetadataIndex(domNodes);

  renderFrameTree(axNodes, mainDomIndex, lines, 0, options, buildState);

  for (const child of childFrames) {
    const childDomIndex = buildDomMetadataIndex(child.domNodes);
    const label = child.frameName || child.frameUrl || child.frameId || "child";
    lines.push(`- iframe ${JSON.stringify(truncateText(label, 90))}:`);
    renderFrameTree(
      child.axNodes,
      childDomIndex,
      lines,
      1,
      {
        ...options,
        ...(child.frameId !== undefined ? { frameId: child.frameId } : {}),
        ...(child.frameUrl !== undefined ? { frameUrl: child.frameUrl } : {}),
        ...(child.frameName !== undefined ? { frameName: child.frameName } : {}),
      },
      buildState,
    );
  }

  const fullText = lines.join("\n").trim();
  const searchedText =
    options.search !== undefined
      ? filterLinesWithContext(fullText, options.search, options.contextLines ?? 5)
      : fullText;

  return {
    text: searchedText,
    fullText,
    refs: buildState.refs,
    refCount: buildState.refs.size,
    approxTokens: Math.ceil(searchedText.length / 4),
    frameCount: 1 + childFrames.length,
    shadowElementCount: buildState.shadowElementCount,
  };
}

function renderFrameTree(
  axNodes: readonly RawAxNode[],
  domIndex: ReadonlyMap<number, DomNodeMeta>,
  lines: string[],
  baseDepth: number,
  options: SnapshotFormatOptions & { readonly frameId?: string },
  state: BuildState,
): void {
  if (axNodes.length === 0) {
    return;
  }
  const byId = new Map<string, RawAxNode>();
  const childIdSet = new Set<string>();
  for (const node of axNodes) {
    byId.set(node.nodeId, node);
    if (node.childIds !== undefined) {
      for (const cid of node.childIds) {
        childIdSet.add(cid);
      }
    }
  }
  const roots = axNodes.filter((n) => !childIdSet.has(n.nodeId));
  const startNodes =
    roots.length > 0 ? roots : [axNodes[0]].filter((n): n is RawAxNode => n !== undefined);
  const visited = new Set<string>();
  const maxDepth = options.maxDepth ?? 48;

  const hasVisibleContent = (candidate: RawAxNode, seen = new Set<string>()): boolean => {
    if (seen.has(candidate.nodeId)) {
      return false;
    }
    seen.add(candidate.nodeId);
    const childNodes = (candidate.childIds ?? [])
      .map((cid) => byId.get(cid))
      .filter((child): child is RawAxNode => child !== undefined);
    for (const child of childNodes) {
      if (child.ignored === true) {
        if (hasVisibleContent(child, seen)) {
          return true;
        }
        continue;
      }
      const childSpec = analyzeAxNode(child, domIndex);
      if (childSpec.role === "text") {
        if (childSpec.name.length > 0) {
          return true;
        }
        continue;
      }
      if (
        childSpec.isInteractive ||
        childSpec.name.length > 0 ||
        childSpec.valueText.length > 0 ||
        childSpec.annotations.length > 0
      ) {
        return true;
      }
      if (hasVisibleContent(child, seen)) {
        return true;
      }
    }
    return false;
  };

  const visit = (node: RawAxNode, depth: number, parentName: string): void => {
    if (visited.has(node.nodeId) || depth > maxDepth) {
      return;
    }
    visited.add(node.nodeId);

    const children = (node.childIds ?? [])
      .map((cid) => byId.get(cid))
      .filter((child): child is RawAxNode => child !== undefined);

    if (node.ignored === true) {
      for (const child of children) {
        visit(child, depth, parentName);
      }
      return;
    }

    const spec = analyzeAxNode(node, domIndex);

    // Deduplicate redundant StaticText repeating parent accessible name.
    if (spec.role === "text") {
      if (spec.name.length === 0 || spec.name === parentName) {
        return;
      }
      if (options.interactiveOnly === true || options.outline === true) {
        return;
      }
      const indent = "  ".repeat(depth);
      lines.push(`${indent}- text: ${JSON.stringify(truncateText(spec.name, 160))}`);
      return;
    }

    // Wrapper flattening: hoist children without extra indentation.
    if (spec.isWrapper) {
      for (const child of children) {
        visit(child, depth, parentName);
      }
      return;
    }

    // Assign ref for interactive controls.
    let assignedRef: string | undefined;
    if (spec.isInteractive) {
      state.refCounter += 1;
      assignedRef = `e${state.refCounter}`;
      const frameKey = options.frameId ?? options.frameUrl ?? "main";
      const dupKey = `${frameKey}\0${spec.role}\0${spec.name}`;
      const nthIndex = state.roleNameCounts.get(dupKey) ?? 0;
      state.roleNameCounts.set(dupKey, nthIndex + 1);
      const inShadowDom = spec.domMeta?.inShadowDom ?? false;
      if (inShadowDom) {
        state.shadowElementCount += 1;
      }

      const target: SnapshotRefTarget = {
        ref: assignedRef,
        role: spec.role,
        name: spec.name,
        isUniqueId: spec.domMeta?.isUniqueId ?? false,
        isUniqueTestId: spec.domMeta?.isUniqueTestId ?? false,
        inShadowDom,
        nthIndex,
        ...(node.backendDOMNodeId !== undefined ? { backendDOMNodeId: node.backendDOMNodeId } : {}),
        ...(options.frameId !== undefined
          ? { frameId: options.frameId }
          : node.frameId !== undefined
            ? { frameId: node.frameId }
            : spec.domMeta?.frameId !== undefined
              ? { frameId: spec.domMeta.frameId }
              : {}),
        ...(options.frameUrl !== undefined ? { frameUrl: options.frameUrl } : {}),
        ...(options.frameName !== undefined ? { frameName: options.frameName } : {}),
        ...(spec.domMeta?.tagName !== undefined ? { tagName: spec.domMeta.tagName } : {}),
        ...(spec.domMeta?.id !== undefined ? { id: spec.domMeta.id } : {}),
        ...(spec.domMeta?.testId !== undefined ? { testId: spec.domMeta.testId } : {}),
        ...(spec.domMeta?.cssSelector !== undefined
          ? { cssSelector: spec.domMeta.cssSelector }
          : {}),
      };
      state.refs.set(assignedRef, target);
    } else if (spec.domMeta?.inShadowDom === true && spec.name.length > 0) {
      state.shadowElementCount += 1;
    }

    const hasVisibleChildren = LIVE_REGION_ROLES.has(spec.role) ? hasVisibleContent(node) : false;
    const emitThisNode = shouldEmitNode(spec, options, hasVisibleChildren);
    const nextDepth = emitThisNode ? depth + 1 : depth;

    if (emitThisNode) {
      const indent = "  ".repeat(options.interactiveOnly === true ? baseDepth : depth);
      const parts: string[] = [`- ${spec.role}`];
      if (spec.name.length > 0) {
        parts.push(JSON.stringify(truncateText(spec.name, 120)));
      }
      if (assignedRef !== undefined) {
        parts.push(`[ref=${assignedRef}]`);
      }
      if (spec.annotations.length > 0) {
        parts.push(`[${spec.annotations.join(", ")}]`);
      }
      if (spec.valueText.length > 0 && spec.valueText !== spec.name) {
        parts.push(`value=${JSON.stringify(spec.valueText)}`);
      }
      if (spec.domMeta?.inShadowDom === true) {
        parts.push("[shadow]");
      }
      lines.push(`${indent}${parts.join(" ")}`);
    }

    const effectiveParentName = spec.name.length > 0 ? spec.name : parentName;
    for (const child of children) {
      visit(child, nextDepth, effectiveParentName);
    }
  };

  for (const root of startNodes) {
    visit(root, baseDepth, "");
  }
}

function shouldEmitNode(
  spec: FormattedNodeSpec,
  options: SnapshotFormatOptions,
  hasVisibleChildren = false,
): boolean {
  if (options.interactiveOnly === true) {
    return spec.isInteractive;
  }
  if (options.outline === true) {
    if (LIVE_REGION_ROLES.has(spec.role)) {
      return hasVisibleChildren || spec.name.length > 0;
    }
    return (
      OUTLINE_KEEP_ROLES.has(spec.rawRole.toLowerCase()) ||
      OUTLINE_KEEP_ROLES.has(spec.role) ||
      spec.isInteractive
    );
  }
  if (LIVE_REGION_ROLES.has(spec.role) && hasVisibleChildren) {
    return true;
  }
  // Skip completely empty unnamed containers with no value or annotations unless landmark/document.
  if (
    !spec.isInteractive &&
    !spec.isLandmark &&
    spec.role !== "document" &&
    spec.role !== "iframe" &&
    spec.role !== "table" &&
    spec.role !== "row" &&
    spec.role !== "list" &&
    spec.name.length === 0 &&
    spec.valueText.length === 0 &&
    spec.annotations.length === 0
  ) {
    return false;
  }
  return true;
}

/**
 * Filter multiline text by string or RegExp match, retaining `±contextLines` lines around
 * every match and joining disjoint hunks with `...`.
 */
export function filterLinesWithContext(
  text: string,
  query: string | RegExp,
  contextLines = 5,
): string {
  if (text.length === 0) {
    return "";
  }
  const lines = text.split("\n");
  const radius = Math.max(0, contextLines);
  const matcher =
    typeof query === "string"
      ? (line: string): boolean => line.toLowerCase().includes(query.toLowerCase())
      : (line: string): boolean => {
          query.lastIndex = 0;
          return query.test(line);
        };

  const included = new Uint8Array(lines.length);
  let matchCount = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line !== undefined && matcher(line)) {
      matchCount += 1;
      const start = Math.max(0, i - radius);
      const end = Math.min(lines.length - 1, i + radius);
      for (let j = start; j <= end; j += 1) {
        included[j] = 1;
      }
    }
  }

  if (matchCount === 0) {
    return `No matches for ${typeof query === "string" ? JSON.stringify(query) : String(query)}`;
  }

  const out: string[] = [];
  let inGap = false;
  for (let i = 0; i < lines.length; i += 1) {
    if (included[i] === 1) {
      if (inGap && out.length > 0) {
        out.push("...");
      }
      inGap = false;
      const line = lines[i];
      if (line !== undefined) {
        out.push(line);
      }
    } else if (out.length > 0) {
      inGap = true;
    }
  }
  return out.join("\n");
}

interface DiffOp {
  readonly kind: "equal" | "del" | "ins";
  readonly line: string;
}

function computeLineDiffOps(prevLines: readonly string[], currLines: readonly string[]): DiffOp[] {
  const n = prevLines.length;
  const m = currLines.length;

  // Trim shared prefix and suffix for O(diff) speed on large snapshots.
  let prefix = 0;
  while (prefix < n && prefix < m && prevLines[prefix] === currLines[prefix]) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix < n - prefix &&
    suffix < m - prefix &&
    prevLines[n - 1 - suffix] === currLines[m - 1 - suffix]
  ) {
    suffix += 1;
  }

  const midPrev = prevLines.slice(prefix, n - suffix);
  const midCurr = currLines.slice(prefix, m - suffix);
  const aLen = midPrev.length;
  const bLen = midCurr.length;

  const ops: DiffOp[] = [];
  for (let i = 0; i < prefix; i += 1) {
    const line = prevLines[i];
    if (line !== undefined) {
      ops.push({ kind: "equal", line });
    }
  }

  // Fallback to pure replace if middle region exceeds DP cell budget (very large complete rewrites).
  if (aLen * bLen > 400_000) {
    for (const line of midPrev) {
      ops.push({ kind: "del", line });
    }
    for (const line of midCurr) {
      ops.push({ kind: "ins", line });
    }
  } else {
    const stride = bLen + 1;
    const dp = new Int32Array((aLen + 1) * stride);
    for (let i = aLen - 1; i >= 0; i -= 1) {
      const aLine = midPrev[i];
      for (let j = bLen - 1; j >= 0; j -= 1) {
        if (aLine === midCurr[j]) {
          dp[i * stride + j] = (dp[(i + 1) * stride + (j + 1)] ?? 0) + 1;
        } else {
          const down = dp[(i + 1) * stride + j] ?? 0;
          const right = dp[i * stride + (j + 1)] ?? 0;
          dp[i * stride + j] = Math.max(down, right);
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < aLen && j < bLen) {
      const aLine = midPrev[i];
      const bLine = midCurr[j];
      if (aLine !== undefined && aLine === bLine) {
        ops.push({ kind: "equal", line: aLine });
        i += 1;
        j += 1;
      } else {
        const down = dp[(i + 1) * stride + j] ?? 0;
        const right = dp[i * stride + (j + 1)] ?? 0;
        if (down >= right) {
          if (aLine !== undefined) {
            ops.push({ kind: "del", line: aLine });
          }
          i += 1;
        } else {
          if (bLine !== undefined) {
            ops.push({ kind: "ins", line: bLine });
          }
          j += 1;
        }
      }
    }
    while (i < aLen) {
      const aLine = midPrev[i];
      if (aLine !== undefined) {
        ops.push({ kind: "del", line: aLine });
      }
      i += 1;
    }
    while (j < bLen) {
      const bLine = midCurr[j];
      if (bLine !== undefined) {
        ops.push({ kind: "ins", line: bLine });
      }
      j += 1;
    }
  }

  for (let i = n - suffix; i < n; i += 1) {
    const line = prevLines[i];
    if (line !== undefined) {
      ops.push({ kind: "equal", line });
    }
  }
  return ops;
}

function renderUnifiedHunks(ops: readonly DiffOp[], contextRadius = 3): string {
  const changeIndices: number[] = [];
  for (let i = 0; i < ops.length; i += 1) {
    if (ops[i]?.kind !== "equal") {
      changeIndices.push(i);
    }
  }
  if (changeIndices.length === 0) {
    return "";
  }

  const hunks: { start: number; end: number }[] = [];
  for (const idx of changeIndices) {
    const start = Math.max(0, idx - contextRadius);
    const end = Math.min(ops.length - 1, idx + contextRadius);
    const last = hunks.at(-1);
    if (last !== undefined && start <= last.end + 1) {
      last.end = Math.max(last.end, end);
    } else {
      hunks.push({ start, end });
    }
  }

  // Precompute 1-based old/new line numbers for each op index.
  const oldLineAt = new Int32Array(ops.length + 1);
  const newLineAt = new Int32Array(ops.length + 1);
  let oldNum = 1;
  let newNum = 1;
  for (let i = 0; i < ops.length; i += 1) {
    oldLineAt[i] = oldNum;
    newLineAt[i] = newNum;
    const op = ops[i];
    if (op?.kind === "equal") {
      oldNum += 1;
      newNum += 1;
    } else if (op?.kind === "del") {
      oldNum += 1;
    } else if (op?.kind === "ins") {
      newNum += 1;
    }
  }
  oldLineAt[ops.length] = oldNum;
  newLineAt[ops.length] = newNum;

  const out: string[] = [];
  for (const hunk of hunks) {
    let oldCount = 0;
    let newCount = 0;
    const body: string[] = [];
    for (let i = hunk.start; i <= hunk.end; i += 1) {
      const op = ops[i];
      if (op === undefined) {
        continue;
      }
      if (op.kind === "equal") {
        oldCount += 1;
        newCount += 1;
        body.push(` ${op.line}`);
      } else if (op.kind === "del") {
        oldCount += 1;
        body.push(`-${op.line}`);
      } else {
        newCount += 1;
        body.push(`+${op.line}`);
      }
    }
    const oldStart = oldLineAt[hunk.start] ?? 1;
    const newStart = newLineAt[hunk.start] ?? 1;
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    out.push(...body);
  }
  return out.join("\n");
}

/**
 * Compute a smart snapshot diff:
 * - Returns `"No changes"` if identical.
 * - Returns unified diff if `< 50%` of lines changed AND the diff is shorter than the full text.
 * - Otherwise returns the full `current` text.
 */
export function createSmartDiff(previous: string, current: string): SmartDiffResult {
  if (previous === current) {
    return {
      kind: "unchanged",
      text: "No changes",
      changedRatio: 0,
      addedLines: 0,
      removedLines: 0,
    };
  }

  const prevLines = previous.length === 0 ? [] : previous.split("\n");
  const currLines = current.length === 0 ? [] : current.split("\n");
  const ops = computeLineDiffOps(prevLines, currLines);

  let addedLines = 0;
  let removedLines = 0;
  for (const op of ops) {
    if (op.kind === "ins") {
      addedLines += 1;
    } else if (op.kind === "del") {
      removedLines += 1;
    }
  }

  const denominator = Math.max(prevLines.length, currLines.length, 1);
  const changedRatio = (addedLines + removedLines) / (denominator * 2);
  const effectiveRatio = Math.max(addedLines, removedLines) / denominator;
  const diffText = renderUnifiedHunks(ops, 3);

  if (
    effectiveRatio < 0.5 &&
    changedRatio < 0.5 &&
    diffText.length > 0 &&
    diffText.length < current.length
  ) {
    return {
      kind: "diff",
      text: diffText,
      changedRatio: effectiveRatio,
      addedLines,
      removedLines,
    };
  }

  return {
    kind: "full",
    text: current,
    changedRatio: effectiveRatio,
    addedLines,
    removedLines,
  };
}

/**
 * Capture a live compact CDP ARIA accessibility snapshot across main document,
 * open/closed Shadow DOM, and child iframes / OOPIFs.
 */
export async function captureAccessibilitySnapshot(
  page: Page,
  options: SnapshotOptions = {},
): Promise<SnapshotResult> {
  options.signal?.throwIfAborted();
  const cdp = await getCDPSession(page, options.cdpSessions);
  await cdp.send("Accessibility.enable");
  await cdp.send("DOM.enable");

  const [axRes, domRes, frameTreeRes] = await Promise.all([
    cdp.send("Accessibility.getFullAXTree"),
    cdp.send("DOM.getFlattenedDocument", { depth: -1, pierce: true }),
    cdp.send("Page.getFrameTree").catch(() => null),
  ]);
  options.signal?.throwIfAborted();

  const mainFrameId = frameTreeRes?.frameTree.frame.id;
  const mainAxNodes = axRes.nodes as readonly RawAxNode[];
  const mainDomNodes = domRes.nodes as readonly RawDomNode[];

  // Collect child frames (including same-process frames missing from main AX tree & OOPIFs).
  const seenFrameIds = new Set<string>();
  if (mainFrameId !== undefined) {
    seenFrameIds.add(mainFrameId);
  }
  for (const axNode of mainAxNodes) {
    if (axNode.frameId !== undefined && axNode.frameId !== mainFrameId) {
      seenFrameIds.add(axNode.frameId);
    }
  }

  const childFrames: StitchedAxFrame[] = [];
  const mainFrame = page.mainFrame();

  // Check CDP child frame IDs from Page.getFrameTree first (same-process iframes).
  interface CdpFrameTreeLike {
    readonly frame: { readonly id: string; readonly url: string; readonly name?: string };
    readonly childFrames?: readonly CdpFrameTreeLike[];
  }
  const cdpChildFrames: { readonly id: string; readonly url: string; readonly name?: string }[] =
    [];
  const walkCdpFrameTree = (tree: CdpFrameTreeLike): void => {
    for (const child of tree.childFrames ?? []) {
      const f = child.frame;
      cdpChildFrames.push({
        id: f.id,
        url: f.url,
        ...(f.name !== undefined && f.name.length > 0 ? { name: f.name } : {}),
      });
      walkCdpFrameTree(child);
    }
  };
  if (frameTreeRes !== null) {
    walkCdpFrameTree(frameTreeRes.frameTree);
  }

  const coveredUrls = new Set<string>([page.url()]);
  for (const child of cdpChildFrames) {
    if (seenFrameIds.has(child.id)) {
      coveredUrls.add(child.url);
      continue;
    }
    try {
      const childAx = await cdp.send("Accessibility.getFullAXTree", { frameId: child.id });
      const nodes = childAx.nodes as readonly RawAxNode[];
      if (nodes.length > 0) {
        childFrames.push({
          frameId: child.id,
          frameUrl: child.url,
          ...(child.name !== undefined ? { frameName: child.name } : {}),
          axNodes: nodes,
          domNodes: mainDomNodes,
        });
        seenFrameIds.add(child.id);
        coveredUrls.add(child.url);
      }
    } catch {
      // OOPIF frames require their own frame CDPSession; handled below.
    }
  }

  // Handle OOPIF child frames via per-frame CDPSession.
  for (const frame of page.frames()) {
    if (frame === mainFrame || frame.isDetached()) {
      continue;
    }
    const url = frame.url();
    if (url.length === 0 || url === "about:blank" || coveredUrls.has(url)) {
      continue;
    }
    try {
      const frameCdp = await page.context().newCDPSession(frame);
      try {
        await frameCdp.send("Accessibility.enable");
        await frameCdp.send("DOM.enable");
        const [fAx, fDom] = await Promise.all([
          frameCdp.send("Accessibility.getFullAXTree"),
          frameCdp.send("DOM.getFlattenedDocument", { depth: -1, pierce: true }),
        ]);
        const fName = frame.name();
        childFrames.push({
          frameUrl: url,
          ...(fName.length > 0 ? { frameName: fName } : {}),
          axNodes: fAx.nodes as readonly RawAxNode[],
          domNodes: fDom.nodes as readonly RawDomNode[],
        });
        coveredUrls.add(url);
      } finally {
        await frameCdp.detach().catch(() => {});
      }
    } catch {
      // Cross-origin frame session unavailable or frame detached mid-snapshot.
    }
  }

  const formatted = formatAccessibilitySnapshot(
    mainAxNodes,
    mainDomNodes,
    {
      ...options,
      frameUrl: page.url(),
    },
    childFrames,
  );

  if (options.previousSnapshot !== undefined) {
    const diff = createSmartDiff(options.previousSnapshot, formatted.text);
    return {
      ...formatted,
      text: diff.text,
      approxTokens: Math.ceil(diff.text.length / 4),
      diff,
    };
  }

  return formatted;
}

/**
 * Normalize a ref string (`"e3"`, `"@e3"`, `"[ref=e3]"`) to canonical `"e3"` format.
 */
export function normalizeSnapshotRef(rawRef: string): string {
  const trimmed = rawRef.trim();
  const bracketMatch = /^\[ref=(e\d+)\]$/i.exec(trimmed);
  if (bracketMatch?.[1] !== undefined) {
    return bracketMatch[1].toLowerCase();
  }
  const atMatch = /^@?(e\d+)$/i.exec(trimmed);
  if (atMatch?.[1] !== undefined) {
    return atMatch[1].toLowerCase();
  }
  throw new Error(`invalid snapshot ref "${rawRef}": expected e1..eN`);
}

function resolveTargetFrame(page: Page, target: SnapshotRefTarget): Frame {
  if (target.frameName !== undefined && target.frameName.length > 0) {
    const byName = page.frame({ name: target.frameName });
    if (byName !== null && !byName.isDetached()) {
      return byName;
    }
  }
  if (target.frameUrl !== undefined && target.frameUrl !== page.url()) {
    const byUrl = page.frames().find((f) => !f.isDetached() && f.url() === target.frameUrl);
    if (byUrl !== undefined) {
      return byUrl;
    }
  }
  return page.mainFrame();
}

/**
 * Resolve an `e1..eN` snapshot ref back to a live Playwright `Locator` across main frame,
 * open Shadow DOM (pierced natively by Playwright CSS/role engines), and child iframes/OOPIFs.
 */
export function refToLocator(page: Page, ref: string, refMap: SnapshotRefMap): Locator {
  const key = normalizeSnapshotRef(ref);
  const target = refMap.get(key);
  if (target === undefined) {
    throw new Error(`snapshot ref "${key}" not found (capture a fresh snapshot first)`);
  }

  const frame = resolveTargetFrame(page, target);

  if (target.isUniqueTestId && target.testId !== undefined) {
    return frame.locator(`[data-testid="${escapeCssAttributeValue(target.testId)}"]`);
  }
  if (target.isUniqueId && target.id !== undefined) {
    return frame.locator(`#${escapeCssIdentifier(target.id)}`);
  }

  const ariaRole = asPlaywrightAriaRole(target.role);
  if (ariaRole !== null && target.name.length > 0) {
    return frame.getByRole(ariaRole, { name: target.name, exact: true }).nth(target.nthIndex);
  }

  if (target.cssSelector !== undefined && target.cssSelector.length > 0) {
    return frame.locator(target.cssSelector).nth(target.nthIndex);
  }

  if (ariaRole !== null) {
    return frame.getByRole(ariaRole).nth(target.nthIndex);
  }

  throw new Error(`unable to construct locator for snapshot ref "${key}" (role=${target.role})`);
}
