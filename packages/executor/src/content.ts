// SPDX-License-Identifier: Apache-2.0

import type { Frame, Locator, Page, Request, Response } from "playwright-core";
import { scrubSensitiveText } from "./security.ts";
import { type CapturedPageLog, ExecutorSession, type PageLogCollector } from "./session.ts";
import { refToLocator, type SnapshotRefMap } from "./snapshot.ts";

export interface SemanticTextNode {
  readonly kind: "text";
  readonly text: string;
}

export interface SemanticElementNode {
  readonly kind: "element";
  readonly tag: string;
  readonly attrs: Readonly<Record<string, string>>;
  readonly children: readonly SemanticDomNode[];
  readonly fromShadowRoot?: boolean;
  readonly checked?: boolean;
  readonly value?: string;
}

export type SemanticDomNode = SemanticTextNode | SemanticElementNode;

export interface MarkdownExtractionStats {
  readonly headings: number;
  readonly tables: number;
  readonly codeBlocks: number;
  readonly links: number;
  readonly listItems: number;
  readonly shadowRootsPierced: number;
}

export interface MarkdownExtractionOptions {
  /** Include navigation/header/footer/aside chrome (default `false`). */
  readonly includeChrome?: boolean;
  /** Prefer `<main>` / `<article>` / `[role="main"]` when present (default `true`). */
  readonly mainContentOnly?: boolean;
  /** Base URL used to resolve relative links. */
  readonly baseUrl?: string;
  /** Optional CSS selector restricting extraction scope. */
  readonly selector?: string;
  /** Optional max character cap. */
  readonly maxChars?: number;
}

export interface PageMarkdownResult {
  readonly markdown: string;
  readonly title: string;
  readonly url: string;
  readonly charCount: number;
  readonly approxTokens: number;
  readonly wordCount: number;
  readonly stats: MarkdownExtractionStats;
}

export interface CleanHtmlOptions {
  readonly selector?: string;
  readonly pierceShadowDom?: boolean;
  readonly maxChars?: number;
}

export interface ElementInspection {
  readonly tagName: string;
  readonly id: string;
  readonly classList: readonly string[];
  readonly textPreview: string;
  readonly boundingBox: {
    readonly x: number;
    readonly y: number;
    readonly width: number;
    readonly height: number;
  };
  readonly viewportVisible: boolean;
  readonly clippedByAncestors: boolean;
  readonly scroll: {
    readonly scrollTop: number;
    readonly scrollLeft: number;
    readonly scrollWidth: number;
    readonly scrollHeight: number;
    readonly clientWidth: number;
    readonly clientHeight: number;
    readonly overflowX: string;
    readonly overflowY: string;
    readonly hasHorizontalOverflow: boolean;
    readonly hasVerticalOverflow: boolean;
  };
  readonly computedStyles: Readonly<Record<string, string>>;
  readonly aria: {
    readonly role: string | null;
    readonly label: string | null;
    readonly labelledBy: string | null;
    readonly describedBy: string | null;
    readonly disabled: string | null;
    readonly expanded: string | null;
    readonly checked: string | null;
    readonly selected: string | null;
    readonly invalid: string | null;
    readonly hidden: string | null;
    readonly tabIndex: number;
  };
  readonly inputState: {
    readonly isFormControl: boolean;
    readonly type?: string;
    readonly value?: string;
    readonly checked?: boolean;
    readonly disabled?: boolean;
    readonly readOnly?: boolean;
    readonly required?: boolean;
    readonly placeholder?: string;
    readonly valid?: boolean;
    readonly validationMessage?: string;
  };
}

export interface WaitForPageLoadOptions {
  readonly timeoutMs?: number;
  readonly networkIdleMs?: number;
  readonly waitUntilLoad?: boolean;
  readonly ignoreUrlPatterns?: readonly (string | RegExp)[];
  readonly signal?: AbortSignal;
}

export interface WaitForPageLoadResult {
  readonly loaded: boolean;
  readonly url: string;
  readonly readyState: string;
  readonly elapsedMs: number;
  readonly pendingRequests: number;
}

export interface GetLatestLogsOptions {
  readonly limit?: number;
  readonly level?: CapturedPageLog["level"] | readonly CapturedPageLog["level"][];
  readonly source?: CapturedPageLog["source"] | readonly CapturedPageLog["source"][];
  readonly search?: string | RegExp;
  readonly sinceMs?: number;
  readonly foldConsecutive?: boolean;
}

export interface FormattedLogEntry extends CapturedPageLog {
  readonly count: number;
}

const SKIP_TAGS = new Set<string>([
  "script",
  "style",
  "noscript",
  "template",
  "svg",
  "canvas",
  "head",
  "meta",
  "link",
  "title",
  "iframe",
  "object",
  "embed",
]);

const CHROME_TAGS = new Set<string>(["nav", "header", "footer", "aside"]);
const CHROME_ROLES = new Set<string>([
  "navigation",
  "banner",
  "contentinfo",
  "complementary",
  "search",
]);

const ARIA_TABLE_ROLES = new Set<string>(["grid", "table", "treegrid"]);
const ARIA_CELL_ROLES = new Set<string>(["columnheader", "rowheader", "gridcell", "cell"]);

const CLEAN_HTML_ALLOWED_ATTRS = new Set<string>([
  "id",
  "role",
  "href",
  "src",
  "alt",
  "title",
  "type",
  "name",
  "placeholder",
  "disabled",
  "checked",
  "selected",
  "readonly",
  "required",
  "colspan",
  "rowspan",
  "lang",
  "dir",
  "data-testid",
]);

const VOID_HTML_TAGS = new Set<string>([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

function isHiddenSemanticNode(node: SemanticElementNode): boolean {
  return node.attrs.hidden !== undefined || node.attrs["aria-hidden"] === "true";
}

function isOpenDialogPortal(node: SemanticElementNode): boolean {
  if (isHiddenSemanticNode(node)) {
    return false;
  }
  if (node.tag === "dialog") {
    return node.attrs.open !== undefined;
  }
  const role = node.attrs.role?.toLowerCase();
  return role === "dialog" || role === "alertdialog";
}

function collectMarkdownRoots(
  root: SemanticElementNode,
  targetRoot: SemanticElementNode,
  includeChrome: boolean,
): { primary: SemanticElementNode; portals: SemanticElementNode[] } {
  let primary = targetRoot;
  const containsTarget = (node: SemanticDomNode): boolean =>
    node === targetRoot || (node.kind === "element" && node.children.some(containsTarget));
  const portals: SemanticElementNode[] = [];

  const walk = (node: SemanticElementNode): void => {
    if (node === targetRoot || SKIP_TAGS.has(node.tag) || isHiddenSemanticNode(node)) {
      return;
    }
    if (!includeChrome && isChromeNode(node)) {
      return;
    }
    if (node !== root && isOpenDialogPortal(node)) {
      // Render an enclosing portal in place of its primary subtree, preserving
      // both the surrounding content and the position of nested dialogs.
      if (containsTarget(node)) {
        primary = node;
      } else {
        portals.push(node);
      }
      return;
    }
    for (const child of node.children) {
      if (child.kind === "element") {
        walk(child);
      }
    }
  };

  walk(root);
  return { primary, portals };
}

function isChromeNode(node: SemanticElementNode): boolean {
  if (CHROME_TAGS.has(node.tag)) {
    return true;
  }
  const role = node.attrs.role?.toLowerCase();
  if (role !== undefined && CHROME_ROLES.has(role)) {
    return true;
  }
  const ariaLabel = node.attrs["aria-label"]?.toLowerCase() ?? "";
  if (ariaLabel.includes("cookie") || ariaLabel.includes("consent")) {
    return true;
  }
  if (node.attrs["data-cookie-banner"] !== undefined) {
    return true;
  }
  return false;
}

function escapeHtmlAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function escapeHtmlText(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function normalizeInlineWhitespace(text: string): string {
  return text.replace(/\u00a0/g, " ").replace(/[ \t\r\n]+/g, " ");
}

function trimEdgeNewlines(input: string): string {
  let start = 0;
  let end = input.length;
  while (start < end && input.charCodeAt(start) === 10) {
    start += 1;
  }
  while (end > start && input.charCodeAt(end - 1) === 10) {
    end -= 1;
  }
  return input.slice(start, end);
}

function normalizeMarkdownLines(input: string): string {
  const rawLines = input.split("\n");
  const out: string[] = [];
  let consecutiveBlanks = 0;
  for (const rawLine of rawLines) {
    const trimmedRight = rawLine.trimEnd();
    if (trimmedRight.length === 0) {
      consecutiveBlanks += 1;
      if (consecutiveBlanks <= 1 && out.length > 0) {
        out.push("");
      }
    } else {
      consecutiveBlanks = 0;
      out.push(trimmedRight);
    }
  }
  while (out.length > 0 && out.at(-1) === "") {
    out.pop();
  }
  return out.join("\n").trim();
}

function resolveHref(rawHref: string, baseUrl?: string): string | null {
  const trimmed = rawHref.trim();
  if (
    trimmed.length === 0 ||
    trimmed.startsWith("javascript:") ||
    trimmed.startsWith("vbscript:") ||
    trimmed.startsWith("data:")
  ) {
    return null;
  }
  if (baseUrl !== undefined && baseUrl.length > 0) {
    try {
      return new URL(trimmed, baseUrl).toString();
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

function extractRawText(node: SemanticDomNode): string {
  if (node.kind === "text") {
    return node.text;
  }
  if (SKIP_TAGS.has(node.tag)) {
    return "";
  }
  return node.children.map(extractRawText).join("");
}

function detectCodeLanguage(node: SemanticElementNode): string {
  const classes = [node.attrs.class ?? ""];
  const firstChild = node.children[0];
  if (firstChild !== undefined && firstChild.kind === "element" && firstChild.tag === "code") {
    classes.push(firstChild.attrs.class ?? "");
  }
  const joined = classes.join(" ");
  const match = /(?:language-|lang-)([a-zA-Z0-9_+#.-]+)/.exec(joined);
  return match?.[1] ?? "";
}

function chooseCodeFence(code: string): string {
  let maxTicks = 2;
  const matches = code.match(/`+/g);
  if (matches !== null) {
    for (const run of matches) {
      if (run.length > maxTicks) {
        maxTicks = run.length;
      }
    }
  }
  return "`".repeat(maxTicks + 1);
}

function findPrimaryContentNode(root: SemanticElementNode): SemanticElementNode | null {
  let articleFallback: SemanticElementNode | null = null;
  const queue: SemanticElementNode[] = [root];
  while (queue.length > 0) {
    const current = queue.shift();
    if (current === undefined) {
      break;
    }
    if (current !== root) {
      const role = current.attrs.role?.toLowerCase();
      if (current.tag === "main" || role === "main") {
        if (normalizeInlineWhitespace(extractRawText(current)).trim().length > 20) {
          return current;
        }
      }
      if (articleFallback === null && current.tag === "article") {
        if (normalizeInlineWhitespace(extractRawText(current)).trim().length > 40) {
          articleFallback = current;
        }
      }
    }
    for (const child of current.children) {
      if (child.kind === "element" && !SKIP_TAGS.has(child.tag)) {
        queue.push(child);
      }
    }
  }
  return articleFallback;
}

interface RenderContext {
  readonly includeChrome: boolean;
  readonly baseUrl: string | undefined;
  headings: number;
  tables: number;
  codeBlocks: number;
  links: number;
  listItems: number;
  shadowRootsPierced: number;
}

function renderInline(nodes: readonly SemanticDomNode[], ctx: RenderContext): string {
  const parts: string[] = [];
  for (const node of nodes) {
    if (node.kind === "text") {
      parts.push(normalizeInlineWhitespace(node.text));
      continue;
    }
    if (SKIP_TAGS.has(node.tag) || isHiddenSemanticNode(node)) {
      continue;
    }
    if (!ctx.includeChrome && isChromeNode(node)) {
      continue;
    }
    if (node.fromShadowRoot === true) {
      ctx.shadowRootsPierced += 1;
    }

    switch (node.tag) {
      case "br":
        parts.push("\n");
        break;
      case "strong":
      case "b": {
        const inner = renderInline(node.children, ctx).trim();
        if (inner.length > 0) {
          parts.push(`**${inner}**`);
        }
        break;
      }
      case "em":
      case "i": {
        const inner = renderInline(node.children, ctx).trim();
        if (inner.length > 0) {
          parts.push(`*${inner}*`);
        }
        break;
      }
      case "del":
      case "s": {
        const inner = renderInline(node.children, ctx).trim();
        if (inner.length > 0) {
          parts.push(`~~${inner}~~`);
        }
        break;
      }
      case "code": {
        const raw = extractRawText(node).replace(/\s+/g, " ").trim();
        if (raw.length > 0) {
          if (raw.includes("`")) {
            parts.push(`\`\` ${raw} \`\``);
          } else {
            parts.push(`\`${raw}\``);
          }
        }
        break;
      }
      case "a": {
        const text = renderInline(node.children, ctx).trim();
        const href =
          node.attrs.href !== undefined ? resolveHref(node.attrs.href, ctx.baseUrl) : null;
        if (href !== null && text.length > 0) {
          ctx.links += 1;
          parts.push(text === href ? `<${href}>` : `[${text}](${href})`);
        } else if (text.length > 0) {
          parts.push(text);
        }
        break;
      }
      case "img": {
        const alt = (node.attrs.alt ?? "").trim();
        const src = node.attrs.src !== undefined ? resolveHref(node.attrs.src, ctx.baseUrl) : null;
        if (alt.length > 0 && src !== null) {
          parts.push(`![${alt}](${src})`);
        }
        break;
      }
      case "input": {
        if (node.attrs.type?.toLowerCase() === "checkbox") {
          parts.push(node.checked === true ? "[x] " : "[ ] ");
        }
        break;
      }
      default:
        parts.push(renderInline(node.children, ctx));
        break;
    }
  }
  return parts.join("").replace(/ {2,}/g, " ");
}

function formatGfmTable(rows: readonly (readonly string[])[]): string {
  const first = rows[0];
  if (first === undefined) {
    return "";
  }
  const colCount = rows.reduce((max, row) => Math.max(max, row.length), 0);
  if (colCount === 0) {
    return "";
  }
  const padRow = (cells: readonly string[]): string => {
    const padded: string[] = [];
    for (let i = 0; i < colCount; i += 1) {
      padded.push(cells[i] ?? "");
    }
    return `| ${padded.join(" | ")} |`;
  };
  const separator = `| ${Array.from({ length: colCount }, () => "---").join(" | ")} |`;
  const lines: string[] = [padRow(first), separator];
  for (let i = 1; i < rows.length; i += 1) {
    const row = rows[i];
    if (row !== undefined) {
      lines.push(padRow(row));
    }
  }
  return lines.join("\n");
}

function renderTable(tableNode: SemanticElementNode, ctx: RenderContext): string {
  const rows: string[][] = [];

  const collectRows = (node: SemanticElementNode): void => {
    for (const child of node.children) {
      if (child.kind !== "element" || SKIP_TAGS.has(child.tag) || isHiddenSemanticNode(child)) {
        continue;
      }
      if (child.tag === "thead" || child.tag === "tbody" || child.tag === "tfoot") {
        collectRows(child);
      } else if (child.tag === "tr") {
        const cells: string[] = [];
        for (const cell of child.children) {
          if (
            cell.kind === "element" &&
            !isHiddenSemanticNode(cell) &&
            (cell.tag === "th" || cell.tag === "td")
          ) {
            const cellText = renderInline(cell.children, ctx)
              .replace(/\n+/g, " ")
              .replaceAll("|", "\\|")
              .trim();
            cells.push(cellText);
          }
        }
        if (cells.length > 0) {
          rows.push(cells);
        }
      }
    }
  };

  collectRows(tableNode);
  if (rows.length === 0) {
    return "";
  }

  ctx.tables += 1;
  return formatGfmTable(rows);
}

function renderAriaGridTable(gridNode: SemanticElementNode, ctx: RenderContext): string {
  const rows: string[][] = [];

  const collectCells = (rowNode: SemanticElementNode, out: string[]): void => {
    for (const child of rowNode.children) {
      if (child.kind !== "element" || SKIP_TAGS.has(child.tag) || isHiddenSemanticNode(child)) {
        continue;
      }
      if (!ctx.includeChrome && isChromeNode(child)) {
        continue;
      }
      const role = child.attrs.role?.toLowerCase();
      if (role !== undefined && ARIA_CELL_ROLES.has(role)) {
        const cellText = renderInline(child.children, ctx)
          .replace(/\n+/g, " ")
          .replaceAll("|", "\\|")
          .trim();
        out.push(cellText);
        continue;
      }
      if (
        child.tag === "table" ||
        role === "row" ||
        (role !== undefined && ARIA_TABLE_ROLES.has(role))
      ) {
        continue;
      }
      collectCells(child, out);
    }
  };

  const collectRows = (node: SemanticElementNode): void => {
    for (const child of node.children) {
      if (child.kind !== "element" || SKIP_TAGS.has(child.tag) || isHiddenSemanticNode(child)) {
        continue;
      }
      if (!ctx.includeChrome && isChromeNode(child)) {
        continue;
      }
      const role = child.attrs.role?.toLowerCase();
      if (role === "row") {
        const cells: string[] = [];
        collectCells(child, cells);
        if (cells.length > 0) {
          rows.push(cells);
        }
        continue;
      }
      if (child.tag === "table" || (role !== undefined && ARIA_TABLE_ROLES.has(role))) {
        continue;
      }
      collectRows(child);
    }
  };

  collectRows(gridNode);
  if (rows.length === 0) {
    return "";
  }

  ctx.tables += 1;
  return formatGfmTable(rows);
}

function renderList(listNode: SemanticElementNode, ctx: RenderContext, depth: number): string {
  const ordered = listNode.tag === "ol";
  const lines: string[] = [];
  let itemIndex = 1;
  const indent = "  ".repeat(depth);

  for (const child of listNode.children) {
    if (child.kind !== "element" || child.tag !== "li") {
      continue;
    }
    ctx.listItems += 1;
    const inlineParts: SemanticDomNode[] = [];
    const nestedLists: SemanticElementNode[] = [];

    for (const liChild of child.children) {
      if (liChild.kind === "element" && (liChild.tag === "ul" || liChild.tag === "ol")) {
        nestedLists.push(liChild);
      } else {
        inlineParts.push(liChild);
      }
    }

    const prefix = ordered ? `${itemIndex}. ` : "- ";
    itemIndex += 1;
    const text = renderInline(inlineParts, ctx).trim();
    if (text.length > 0) {
      lines.push(`${indent}${prefix}${text}`);
    }
    for (const nested of nestedLists) {
      const renderedNested = renderList(nested, ctx, depth + 1);
      if (renderedNested.length > 0) {
        lines.push(renderedNested);
      }
    }
  }
  return lines.join("\n");
}

function renderBlocks(nodes: readonly SemanticDomNode[], ctx: RenderContext): string {
  const blocks: string[] = [];
  let pendingInline: SemanticDomNode[] = [];

  const flushInline = (): void => {
    if (pendingInline.length === 0) {
      return;
    }
    const text = renderInline(pendingInline, ctx).trim();
    pendingInline = [];
    if (text.length > 0) {
      blocks.push(text);
    }
  };

  for (const node of nodes) {
    if (node.kind === "text") {
      if (node.text.trim().length > 0) {
        pendingInline.push(node);
      }
      continue;
    }
    if (SKIP_TAGS.has(node.tag) || isHiddenSemanticNode(node)) {
      continue;
    }
    if (node.tag === "dialog" && node.attrs.open === undefined) {
      continue;
    }
    if (!ctx.includeChrome && isChromeNode(node)) {
      continue;
    }
    if (node.fromShadowRoot === true) {
      ctx.shadowRootsPierced += 1;
    }

    const ariaRole = node.attrs.role?.toLowerCase();
    if (node.tag !== "table" && ariaRole !== undefined && ARIA_TABLE_ROLES.has(ariaRole)) {
      flushInline();
      const renderedGrid = renderAriaGridTable(node, ctx);
      if (renderedGrid.length > 0) {
        blocks.push(renderedGrid);
        continue;
      }
    }

    const headingMatch = /^h([1-6])$/.exec(node.tag);
    if (headingMatch?.[1] !== undefined) {
      flushInline();
      const level = Number(headingMatch[1]);
      const text = renderInline(node.children, ctx).trim();
      if (text.length > 0) {
        ctx.headings += 1;
        blocks.push(`${"#".repeat(level)} ${text}`);
      }
      continue;
    }

    switch (node.tag) {
      case "p": {
        flushInline();
        const text = renderInline(node.children, ctx).trim();
        if (text.length > 0) {
          blocks.push(text);
        }
        break;
      }
      case "hr": {
        flushInline();
        blocks.push("---");
        break;
      }
      case "pre": {
        flushInline();
        const rawCode = trimEdgeNewlines(extractRawText(node));
        if (rawCode.length > 0) {
          ctx.codeBlocks += 1;
          const lang = detectCodeLanguage(node);
          const fence = chooseCodeFence(rawCode);
          blocks.push(`${fence}${lang}\n${rawCode}\n${fence}`);
        }
        break;
      }
      case "blockquote": {
        flushInline();
        const inner = renderBlocks(node.children, ctx).trim();
        if (inner.length > 0) {
          const quoted = inner
            .split("\n")
            .map((line) => (line.length > 0 ? `> ${line}` : ">"))
            .join("\n");
          blocks.push(quoted);
        }
        break;
      }
      case "ul":
      case "ol": {
        flushInline();
        const rendered = renderList(node, ctx, 0);
        if (rendered.length > 0) {
          blocks.push(rendered);
        }
        break;
      }
      case "table": {
        flushInline();
        const rendered =
          renderTable(node, ctx) ||
          (ariaRole !== undefined && ARIA_TABLE_ROLES.has(ariaRole)
            ? renderAriaGridTable(node, ctx)
            : "");
        if (rendered.length > 0) {
          blocks.push(rendered);
        }
        break;
      }
      case "dl": {
        flushInline();
        const dlLines: string[] = [];
        for (const item of node.children) {
          if (item.kind === "element" && item.tag === "dt") {
            const term = renderInline(item.children, ctx).trim();
            if (term.length > 0) {
              dlLines.push(`**${term}**`);
            }
          } else if (item.kind === "element" && item.tag === "dd") {
            const def = renderInline(item.children, ctx).trim();
            if (def.length > 0) {
              dlLines.push(`: ${def}`);
            }
          }
        }
        if (dlLines.length > 0) {
          blocks.push(dlLines.join("\n"));
        }
        break;
      }
      case "div":
      case "section":
      case "article":
      case "main":
      case "body":
      case "form":
      case "fieldset":
      case "figure":
      case "figcaption":
      case "details":
      case "summary":
      case "dialog":
      case "header":
      case "footer":
      case "aside":
      case "nav": {
        flushInline();
        const inner = renderBlocks(node.children, ctx).trim();
        if (inner.length > 0) {
          blocks.push(inner);
        }
        break;
      }
      default: {
        // Custom elements / Shadow hosts often act as block containers when they hold block children.
        const hasBlockChild = node.children.some(
          (c) =>
            c.kind === "element" &&
            (c.tag === "p" ||
              c.tag === "div" ||
              c.tag === "ul" ||
              c.tag === "ol" ||
              c.tag === "table" ||
              c.tag === "pre" ||
              c.tag === "blockquote" ||
              /^h[1-6]$/.test(c.tag) ||
              (c.attrs.role !== undefined && ARIA_TABLE_ROLES.has(c.attrs.role.toLowerCase())) ||
              c.fromShadowRoot === true),
        );
        if (hasBlockChild || node.fromShadowRoot === true) {
          flushInline();
          const inner = renderBlocks(node.children, ctx).trim();
          if (inner.length > 0) {
            blocks.push(inner);
          }
        } else {
          pendingInline.push(node);
        }
        break;
      }
    }
  }

  flushInline();
  return blocks.join("\n\n");
}

const MARKDOWN_TRUNCATED = "\n\n...[truncated]";

function truncateContent(text: string, limit: number, marker: string): string {
  // Keep a useful prefix when the entire marker cannot fit.
  if (limit < marker.length) {
    return text.slice(0, Math.max(0, limit));
  }
  return text.slice(0, limit - marker.length) + marker;
}

/**
 * Pure converter from a Shadow-pierced `SemanticDomNode` tree into clean GitHub-Flavored Markdown.
 */
export function renderSemanticTreeToMarkdown(
  root: SemanticElementNode,
  options: MarkdownExtractionOptions = {},
): Omit<PageMarkdownResult, "title" | "url"> {
  const ctx: RenderContext = {
    includeChrome: options.includeChrome === true,
    baseUrl: options.baseUrl,
    headings: 0,
    tables: 0,
    codeBlocks: 0,
    links: 0,
    listItems: 0,
    shadowRootsPierced: 0,
  };

  const targetRoot =
    options.mainContentOnly !== false ? (findPrimaryContentNode(root) ?? root) : root;

  const { primary, portals } =
    targetRoot === root
      ? { primary: root, portals: [] }
      : collectMarkdownRoots(root, targetRoot, ctx.includeChrome);

  const sections: string[] = [];
  const mainMarkdown = normalizeMarkdownLines(renderBlocks(primary.children, ctx));
  if (mainMarkdown.length > 0) {
    sections.push(mainMarkdown);
  }
  for (const portal of portals) {
    const portalMarkdown = normalizeMarkdownLines(renderBlocks([portal], ctx));
    if (portalMarkdown.length > 0) {
      sections.push(portalMarkdown);
    }
  }

  let markdown = normalizeMarkdownLines(sections.join("\n\n"));

  if (options.maxChars !== undefined && markdown.length > options.maxChars) {
    markdown = truncateContent(markdown, options.maxChars, MARKDOWN_TRUNCATED);
  }

  const wordCount =
    markdown.length === 0 ? 0 : markdown.split(/\s+/).filter((w) => w.length > 0).length;

  return {
    markdown,
    charCount: markdown.length,
    approxTokens: Math.ceil(markdown.length / 4),
    wordCount,
    stats: {
      headings: ctx.headings,
      tables: ctx.tables,
      codeBlocks: ctx.codeBlocks,
      links: ctx.links,
      listItems: ctx.listItems,
      shadowRootsPierced: ctx.shadowRootsPierced,
    },
  };
}

/**
 * Pure serializer from a `SemanticDomNode` tree into clean, bloat-stripped semantic HTML.
 */
export function renderSemanticTreeToCleanHtml(node: SemanticDomNode, depth = 0): string {
  if (node.kind === "text") {
    const normalized = normalizeInlineWhitespace(node.text).trim();
    return normalized.length > 0 ? escapeHtmlText(normalized) : "";
  }
  if (SKIP_TAGS.has(node.tag)) {
    return "";
  }

  const keptAttrs: string[] = [];
  for (const [k, v] of Object.entries(node.attrs)) {
    const lower = k.toLowerCase();
    if (CLEAN_HTML_ALLOWED_ATTRS.has(lower) || lower.startsWith("aria-")) {
      keptAttrs.push(`${lower}="${escapeHtmlAttr(v)}"`);
    }
  }
  const attrSuffix = keptAttrs.length > 0 ? ` ${keptAttrs.join(" ")}` : "";
  const indent = "  ".repeat(depth);

  if (VOID_HTML_TAGS.has(node.tag)) {
    return `${indent}<${node.tag}${attrSuffix}>`;
  }

  const renderedChildren = node.children
    .map((child) => renderSemanticTreeToCleanHtml(child, depth + 1))
    .filter((chunk) => chunk.length > 0);

  if (renderedChildren.length === 0) {
    if (keptAttrs.length === 0) {
      return "";
    }
    return `${indent}<${node.tag}${attrSuffix}></${node.tag}>`;
  }

  const allShortInline =
    renderedChildren.length === 1 &&
    renderedChildren[0]?.includes("\n") === false &&
    (renderedChildren[0]?.length ?? 0) < 90;

  if (allShortInline) {
    return `${indent}<${node.tag}${attrSuffix}>${renderedChildren[0]?.trim() ?? ""}</${node.tag}>`;
  }

  return `${indent}<${node.tag}${attrSuffix}>\n${renderedChildren.join("\n")}\n${indent}</${node.tag}>`;
}

const RAW_HTML_SKIP_TAGS = new Set<string>(["script", "style", "noscript", "template", "svg"]);

function parseAllowedTagAttributes(rawAttrs: string): string {
  const out: string[] = [];
  let i = 0;
  const len = rawAttrs.length;
  while (i < len) {
    while (i < len && /\s/.test(rawAttrs[i] ?? "")) {
      i += 1;
    }
    if (i >= len || rawAttrs[i] === "/") {
      break;
    }
    const nameStart = i;
    while (i < len && !/[\s=/>]/.test(rawAttrs[i] ?? "")) {
      i += 1;
    }
    const name = rawAttrs.slice(nameStart, i).toLowerCase();
    while (i < len && /\s/.test(rawAttrs[i] ?? "")) {
      i += 1;
    }
    let value = "";
    let hasValue = false;
    if (rawAttrs[i] === "=") {
      hasValue = true;
      i += 1;
      while (i < len && /\s/.test(rawAttrs[i] ?? "")) {
        i += 1;
      }
      const quote = rawAttrs[i];
      if (quote === '"' || quote === "'") {
        i += 1;
        const valStart = i;
        const endQuote = rawAttrs.indexOf(quote, i);
        if (endQuote === -1) {
          value = rawAttrs.slice(valStart);
          i = len;
        } else {
          value = rawAttrs.slice(valStart, endQuote);
          i = endQuote + 1;
        }
      } else {
        const valStart = i;
        while (i < len && !/[\s>]/.test(rawAttrs[i] ?? "")) {
          i += 1;
        }
        value = rawAttrs.slice(valStart, i);
      }
    }
    if (name.length > 0 && (CLEAN_HTML_ALLOWED_ATTRS.has(name) || name.startsWith("aria-"))) {
      out.push(hasValue ? `${name}="${escapeHtmlAttr(value)}"` : name);
    }
  }
  return out.length > 0 ? ` ${out.join(" ")}` : "";
}

/**
 * Single-pass linear HTML cleaner removing comments, non-semantic blocks (`script`, `style`,
 * `noscript`, `template`, `svg`), and non-allowlisted attributes without regex backtracking.
 */
export function cleanHtmlString(rawHtml: string): string {
  const chunks: string[] = [];
  const lower = rawHtml.toLowerCase();
  const len = rawHtml.length;
  let i = 0;

  while (i < len) {
    const lt = rawHtml.indexOf("<", i);
    if (lt === -1) {
      chunks.push(rawHtml.slice(i));
      break;
    }
    if (lt > i) {
      chunks.push(rawHtml.slice(i, lt));
    }

    // HTML comment: skip cleanly until closing "-->" or EOF.
    if (rawHtml.startsWith("<!--", lt)) {
      const endComment = rawHtml.indexOf("-->", lt + 4);
      i = endComment === -1 ? len : endComment + 3;
      continue;
    }

    // Doctype or processing instruction: preserve or skip cleanly.
    if (rawHtml.startsWith("<!", lt) || rawHtml.startsWith("<?", lt)) {
      const gt = rawHtml.indexOf(">", lt + 2);
      i = gt === -1 ? len : gt + 1;
      continue;
    }

    const gt = rawHtml.indexOf(">", lt + 1);
    if (gt === -1) {
      break;
    }

    const inside = rawHtml.slice(lt + 1, gt).trim();
    const isClosing = inside.startsWith("/");
    const body = isClosing ? inside.slice(1).trim() : inside;
    const spaceIdx = body.search(/[\s/]/);
    const tagName = (spaceIdx === -1 ? body : body.slice(0, spaceIdx)).toLowerCase();

    if (!isClosing && RAW_HTML_SKIP_TAGS.has(tagName)) {
      const closeMarker = `</${tagName}`;
      const closeIdx = lower.indexOf(closeMarker, gt + 1);
      if (closeIdx === -1) {
        i = len;
      } else {
        const closeGt = rawHtml.indexOf(">", closeIdx + closeMarker.length);
        i = closeGt === -1 ? len : closeGt + 1;
      }
      continue;
    }

    if (tagName.length > 0 && /^[a-z][a-z0-9-]*$/.test(tagName)) {
      if (isClosing) {
        chunks.push(`</${tagName}>`);
      } else {
        const selfClosing = body.endsWith("/");
        const rawAttrs =
          spaceIdx === -1 ? "" : body.slice(spaceIdx, selfClosing ? body.length - 1 : body.length);
        const safeAttrs = parseAllowedTagAttributes(rawAttrs);
        chunks.push(`<${tagName}${safeAttrs}${selfClosing ? " /" : ""}>`);
      }
    }
    i = gt + 1;
  }

  return normalizeMarkdownLines(chunks.join("").replace(/[ \t]{2,}/g, " "));
}

// Count visits (including attributes and skipped nodes) separately from string
// data. Neither limit alone bounds a very wide tree or a single giant text node.
interface CaptureLimits {
  readonly work: number;
  readonly chars: number;
  readonly timeMs: number;
  readonly metadataChars: number;
}

interface CapturedSemanticDom {
  readonly tree: SemanticElementNode;
  readonly title: string;
  readonly url: string;
  readonly usage?: { work: number; chars: number; truncated: boolean };
}

function captureDomInBrowser({
  selector,
  pierceShadow,
  limits,
}: {
  readonly selector: string | null;
  readonly pierceShadow: boolean;
  readonly limits?: CaptureLimits;
}): CapturedSemanticDom {
  const SKIP = new Set(["script", "style", "noscript", "template", "svg", "canvas", "head"]);
  const deadline = limits ? performance.now() + limits.timeMs : Infinity;
  const metadata = (value: string): string =>
    limits && value.length > limits.metadataChars ? "" : value;
  const title = metadata(document.title);
  const url = metadata(window.location.href);
  const usage = { work: 0, chars: title.length + url.length, truncated: false };

  function charge(size: number): boolean {
    if (limits && size > limits.chars - usage.chars) {
      usage.truncated = true;
      return false;
    }
    usage.chars += size;
    return true;
  }

  function visit(): boolean {
    if (!limits) {
      return true;
    }
    if (usage.work >= limits.work || usage.chars >= limits.chars || performance.now() >= deadline) {
      usage.truncated = true;
      return false;
    }
    usage.work++;
    return true;
  }

  function serializeChildren(
    nodes: Iterable<Node>,
    shadow: boolean,
    depth: number,
  ): SemanticDomNode[] {
    const children: SemanticDomNode[] = [];
    for (const node of nodes) {
      const child = serializeNode(node, shadow, depth + 1);
      if (child !== null) {
        children.push(child);
      }
      if (usage.truncated) {
        break;
      }
    }
    return children;
  }

  function serializeNode(node: Node, fromShadow: boolean, depth: number): SemanticDomNode | null {
    if (!visit() || depth > 40) {
      return null;
    }
    if (node.nodeType === Node.TEXT_NODE) {
      let text = node.textContent ?? "";
      if (text.length === 0) {
        return null;
      }
      if (limits) {
        if (text.length > limits.chars - usage.chars) {
          text = text.slice(0, limits.chars - usage.chars);
          usage.truncated = true;
        }
        usage.chars += text.length;
      }
      return { kind: "text", text };
    }
    if (node.nodeType !== Node.ELEMENT_NODE) {
      return null;
    }
    const el = node as Element;
    const tagName = el.tagName;
    if (limits && tagName.length > limits.chars - usage.chars) {
      usage.truncated = true;
      return null;
    }
    const tag = tagName.toLowerCase();
    if (SKIP.has(tag)) {
      return null;
    }
    if (el.hasAttribute("hidden") || el.getAttribute("aria-hidden") === "true") {
      return null;
    }
    const cs = window.getComputedStyle(el);
    if (cs.display === "none" || cs.visibility === "hidden") {
      return null;
    }
    // Lowercasing can expand Unicode tag names.
    if (!charge(tag.length)) {
      return null;
    }

    // Resolve <slot> projection inside Shadow DOM cleanly.
    if (pierceShadow && tag === "slot" && el instanceof HTMLSlotElement) {
      return {
        kind: "element",
        tag: "span",
        attrs: {},
        children: serializeChildren(el.assignedNodes({ flatten: true }), false, depth),
      };
    }

    const attrs: Record<string, string> = {};
    for (const attr of el.attributes) {
      if (!visit()) {
        break;
      }
      // Never truncate a URL or a control attribute into a different value.
      const { name, value } = attr;
      if (limits && !charge(name.length + value.length)) {
        break;
      }
      attrs[name] = value;
    }

    let children: SemanticDomNode[] = [];
    if (!usage.truncated) {
      if (pierceShadow && el.shadowRoot !== null) {
        if (charge("div".length)) {
          children.push({
            kind: "element",
            tag: "div",
            attrs: {},
            children: serializeChildren(el.shadowRoot.childNodes, true, depth),
            fromShadowRoot: true,
          });
        }
      } else {
        children = serializeChildren(el.childNodes, false, depth);
      }
    }

    const extra: { checked?: boolean; value?: string } = {};
    if (el instanceof HTMLInputElement) {
      if (el.type === "checkbox" || el.type === "radio") {
        extra.checked = el.checked;
      } else if (!limits && el.type !== "password") {
        // Child renderers use only checked state.
        extra.value = el.value;
      }
    }

    return {
      kind: "element",
      tag,
      attrs,
      children,
      ...(fromShadow ? { fromShadowRoot: true } : {}),
      ...extra,
    };
  }

  const rootEl =
    selector !== null
      ? document.querySelector(selector)
      : (document.body ?? document.documentElement);
  const serialized = rootEl !== null ? serializeNode(rootEl, false, 0) : null;

  let tree: SemanticElementNode;
  if (serialized?.kind === "element") {
    tree = serialized;
  } else {
    // The caller always leaves room for this root, even for a hidden document.
    usage.chars += "body".length;
    tree = { kind: "element", tag: "body", attrs: {}, children: [] };
  }
  return {
    tree,
    title,
    url,
    ...(limits ? { usage } : {}),
  };
}

async function captureSemanticDomTree(
  target: Page | Frame,
  options: {
    readonly selector?: string;
    readonly pierceShadowDom?: boolean;
    readonly limits?: CaptureLimits;
  } = {},
): Promise<CapturedSemanticDom> {
  const args = {
    selector: options.selector ?? null,
    pierceShadow: options.pierceShadowDom !== false,
    ...(options.limits ? { limits: options.limits } : {}),
  };
  if ("mainFrame" in target) {
    return await target.evaluate(captureDomInBrowser, args);
  }
  return await target.evaluate(captureDomInBrowser, args);
}

interface ChildFrameMetadata {
  readonly visible: boolean;
  readonly title: string;
  readonly src: string;
}

const MAX_CHILD_FRAMES = 8;
const MAX_CHILD_CANDIDATES = 32;
const FRAME_WORK = 4_096;
const FRAME_CHARS = 65_536;
const FRAME_METADATA_CHARS = 4_096;
const FRAME_TIME_MS = 500;
const TOTAL_WORK = 16_384;
const TOTAL_CHARS = 262_144;
const TOTAL_TIME_MS = 2_000;

const FRAME_TIMEOUT = new Error("Frame capture deadline reached");

async function beforeDeadline<T>(deadline: number, run: () => Promise<T>): Promise<T> {
  const remaining = deadline - performance.now();
  if (remaining <= 0) {
    throw FRAME_TIMEOUT;
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      run(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(FRAME_TIMEOUT), Math.ceil(remaining));
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function frameMetadata(value: string): string {
  return value.length <= FRAME_METADATA_CHARS ? value.trim() : "";
}

async function inspectChildFrameElement(
  frame: Frame,
  deadline: number,
  metadataChars: number,
): Promise<ChildFrameMetadata> {
  const handle = typeof frame.frameElement === "function" ? await frame.frameElement() : null;
  if (!handle) {
    return { visible: true, title: "", src: "" };
  }
  // Keep ownership even if acquisition finishes after the outer deadline. Also
  // bound evaluation separately so a stalled handle still reaches disposal.
  try {
    return await beforeDeadline(deadline, () =>
      handle.evaluate((el: Element, maxChars: number) => {
        if (el.hasAttribute("hidden") || el.getAttribute("aria-hidden") === "true") {
          return { visible: false, title: "", src: "" };
        }
        const cs = window.getComputedStyle(el);
        if (cs.display === "none" || cs.visibility === "hidden") {
          return { visible: false, title: "", src: "" };
        }
        const rect = el.getBoundingClientRect();
        const visible = rect.width > 0 && rect.height > 0;
        const title =
          el.getAttribute("title") ??
          el.getAttribute("aria-label") ??
          el.getAttribute("name") ??
          "";
        const src = el.getAttribute("src") ?? "";
        return {
          visible,
          title: title.length <= maxChars ? title.trim() : "",
          src: src.length <= maxChars ? src.trim() : "",
        };
      }, metadataChars),
    );
  } finally {
    await handle.dispose().catch(() => {});
  }
}

interface CapturedChildFrame {
  readonly dom: CapturedSemanticDom;
  readonly title: string;
  readonly src: string;
}

async function appendVisibleChildFrames(
  page: Page | undefined,
  pierceShadowDom: boolean,
  main: string,
  maxChars: number | undefined,
  separator: string,
  marker: string,
  render: (child: CapturedChildFrame) => string,
): Promise<string> {
  // A default ceiling applies only to additional child content. Leave a large
  // main document intact unless the caller explicitly requested truncation.
  const requested = maxChars === undefined || Number.isNaN(maxChars) ? Infinity : maxChars;
  const limit = Math.min(requested, main.length + TOTAL_CHARS);
  let output = main;
  let truncated = false;
  if (
    main.length >= limit ||
    typeof page?.frames !== "function" ||
    typeof page.mainFrame !== "function"
  ) {
    return main.length > limit ? truncateContent(main, limit, marker) : main;
  }
  const deadline = performance.now() + TOTAL_TIME_MS;
  const mainFrame = page.mainFrame();
  let work = TOTAL_WORK;
  let chars = TOTAL_CHARS;
  let candidates = 0;
  let captures = 0;

  for (const frame of page.frames()) {
    if (frame === mainFrame) {
      continue;
    }
    const remaining = limit - output.length;
    const now = performance.now();
    if (
      remaining <= 0 ||
      work <= 0 ||
      chars < "body".length ||
      now >= deadline ||
      candidates >= MAX_CHILD_CANDIDATES ||
      captures >= MAX_CHILD_FRAMES
    ) {
      truncated = true;
      break;
    }
    candidates++;
    const frameDeadline = Math.min(deadline, now + FRAME_TIME_MS);
    try {
      if (frame.isDetached()) {
        continue;
      }
      // Allow headroom for markup and whitespace removed by the renderer.
      // Leave at least half the allowance for DOM content even when all four
      // metadata fields fit. Reserve each call before awaiting it so a failure
      // or a late result cannot spend the same characters as a later frame.
      const frameChars = Math.min(chars, FRAME_CHARS, Math.floor(1_024 + remaining * 2));
      const metadataChars = Math.min(FRAME_METADATA_CHARS, Math.floor(frameChars / 8));
      const inspectionChars = 2 * metadataChars;
      chars -= inspectionChars;
      const meta = await beforeDeadline(frameDeadline, () =>
        inspectChildFrameElement(frame, frameDeadline, metadataChars),
      );
      const elementChars = meta.title.length + meta.src.length;
      chars += inspectionChars - elementChars;
      if (!meta.visible || frame.isDetached()) {
        continue;
      }
      const limits = {
        work: Math.min(work, FRAME_WORK, 128 + remaining),
        chars: frameChars - elementChars,
        timeMs: frameDeadline - performance.now(),
        metadataChars,
      };
      work -= limits.work;
      chars -= limits.chars;
      captures++;
      const dom = await beforeDeadline(frameDeadline, () =>
        captureSemanticDomTree(frame, { pierceShadowDom, limits }),
      );
      if (dom.usage) {
        work += limits.work - dom.usage.work;
        chars += limits.chars - dom.usage.chars;
        truncated ||= dom.usage.truncated;
      }
      if (frame.isDetached()) {
        continue;
      }
      const rawUrl = frameMetadata(dom.url || frame.url?.() || "");
      if ((!rawUrl || rawUrl === "about:blank") && !extractRawText(dom.tree).trim()) {
        continue;
      }
      const title = frameMetadata(dom.title) || meta.title || frameMetadata(frame.name?.() ?? "");
      const section = render({ dom, title, src: rawUrl || meta.src });
      if (section) {
        const chunk = output ? separator + section : section;
        truncated ||= chunk.length > FRAME_CHARS;
        output += chunk.slice(0, FRAME_CHARS);
      }
    } catch (error) {
      // Inaccessible and navigating frames can be skipped without truncation.
      truncated ||= error === FRAME_TIMEOUT;
    }
  }

  if (truncated || output.length > limit) {
    return truncateContent(output, limit, marker);
  }
  return output;
}

/**
 * Extract clean semantic HTML from the live page (with open Shadow DOM piercing,
 * visible child iframe inclusion, & bloat removal).
 */
export async function getCleanHTML(page: Page, options: CleanHtmlOptions = {}): Promise<string> {
  const pierceShadowDom = options.pierceShadowDom !== false;
  const { tree } = await captureSemanticDomTree(page, {
    ...(options.selector !== undefined ? { selector: options.selector } : {}),
    pierceShadowDom,
  });

  return await appendVisibleChildFrames(
    options.selector === undefined ? page : undefined,
    pierceShadowDom,
    renderSemanticTreeToCleanHtml(tree, 0).trim(),
    options.maxChars,
    "\n",
    "\n<!-- truncated -->",
    (child) => {
      const childHtml = renderSemanticTreeToCleanHtml(child.dom.tree, 1).trim();
      if (childHtml.length === 0) {
        return "";
      }
      const attrs: string[] = [];
      if (child.title.length > 0) {
        attrs.push(`title="${escapeHtmlAttr(scrubSensitiveText(child.title))}"`);
      }
      if (child.src.length > 0) {
        attrs.push(`src="${escapeHtmlAttr(scrubSensitiveText(child.src))}"`);
      }
      const attrSuffix = attrs.length > 0 ? ` ${attrs.join(" ")}` : "";
      return `<iframe${attrSuffix}>\n  ${childHtml}\n</iframe>`;
    },
  );
}

/**
 * Pure-DOM Shadow-piercing Markdown extractor converting live rendered DOM (including open
 * Shadow roots, projected `<slot>`s, open dialog portals, ARIA grids, and visible child iframes)
 * into clean GitHub-Flavored Markdown with nav/script/hidden bloat removed.
 */
export async function getPageMarkdown(
  page: Page,
  options: MarkdownExtractionOptions = {},
): Promise<PageMarkdownResult> {
  const { maxChars, ...renderOptions } = options;
  const { tree, title, url } = await captureSemanticDomTree(page, {
    ...(options.selector !== undefined ? { selector: options.selector } : {}),
    pierceShadowDom: true,
  });
  const mainRendered = renderSemanticTreeToMarkdown(tree, {
    ...renderOptions,
    baseUrl: options.baseUrl ?? url,
  });

  let headings = mainRendered.stats.headings;
  let tables = mainRendered.stats.tables;
  let codeBlocks = mainRendered.stats.codeBlocks;
  let links = mainRendered.stats.links;
  let listItems = mainRendered.stats.listItems;
  let shadowRootsPierced = mainRendered.stats.shadowRootsPierced;

  const markdown = await appendVisibleChildFrames(
    options.selector === undefined ? page : undefined,
    true,
    mainRendered.markdown,
    maxChars,
    "\n\n",
    MARKDOWN_TRUNCATED,
    (child) => {
      const childBaseUrl =
        child.src.length > 0 && child.src !== "about:blank" ? child.src : (options.baseUrl ?? url);
      const childRendered = renderSemanticTreeToMarkdown(child.dom.tree, {
        ...renderOptions,
        mainContentOnly: false,
        baseUrl: childBaseUrl,
      });
      if (childRendered.markdown.length === 0) {
        return "";
      }
      headings += childRendered.stats.headings;
      tables += childRendered.stats.tables;
      codeBlocks += childRendered.stats.codeBlocks;
      links += childRendered.stats.links;
      listItems += childRendered.stats.listItems;
      shadowRootsPierced += childRendered.stats.shadowRootsPierced;
      const frameLabel = scrubSensitiveText(child.title || child.src);
      const header =
        frameLabel.length > 0 ? `## Embedded Frame: ${frameLabel}` : "## Embedded Frame";
      return normalizeMarkdownLines(`${header}\n\n${childRendered.markdown}`);
    },
  );

  const wordCount =
    markdown.length === 0 ? 0 : markdown.split(/\s+/).filter((w) => w.length > 0).length;

  return {
    markdown,
    title,
    url,
    charCount: markdown.length,
    approxTokens: Math.ceil(markdown.length / 4),
    wordCount,
    stats: {
      headings,
      tables,
      codeBlocks,
      links,
      listItems,
      shadowRootsPierced,
    },
  };
}

/**
 * Inspect layout bounds, scroll overflow, computed styles, ARIA properties, and safe input
 * state for a CSS selector, `Locator`, or `e1..eN` snapshot ref.
 */
export async function inspect(
  page: Page,
  target: string | Locator,
  refMap?: SnapshotRefMap,
): Promise<ElementInspection> {
  let locator: Locator;
  if (typeof target !== "string") {
    locator = target;
  } else if (refMap !== undefined && /^(@?e\d+|\[ref=e\d+\])$/i.test(target.trim())) {
    locator = refToLocator(page, target, refMap);
  } else {
    locator = page.locator(target).first();
  }

  return await locator.evaluate((el: Element) => {
    const rect = el.getBoundingClientRect();
    const cs = window.getComputedStyle(el);

    let clippedByAncestors = false;
    let left = rect.left;
    let top = rect.top;
    let right = rect.right;
    let bottom = rect.bottom;
    let parent: Node | null = el.parentNode;
    while (parent !== null) {
      if (parent instanceof ShadowRoot) {
        parent = parent.host;
        continue;
      }
      if (parent instanceof Element) {
        const pcs = window.getComputedStyle(parent);
        const clipsX =
          pcs.overflowX === "hidden" ||
          pcs.overflowX === "clip" ||
          pcs.overflowX === "scroll" ||
          pcs.overflowX === "auto";
        const clipsY =
          pcs.overflowY === "hidden" ||
          pcs.overflowY === "clip" ||
          pcs.overflowY === "scroll" ||
          pcs.overflowY === "auto";
        if (clipsX || clipsY) {
          const ar = parent.getBoundingClientRect();
          if (clipsX && (ar.left > left + 0.5 || ar.right < right - 0.5)) {
            clippedByAncestors = true;
            left = Math.max(left, ar.left);
            right = Math.min(right, ar.right);
          }
          if (clipsY && (ar.top > top + 0.5 || ar.bottom < bottom - 0.5)) {
            clippedByAncestors = true;
            top = Math.max(top, ar.top);
            bottom = Math.min(bottom, ar.bottom);
          }
        }
        parent = parent.parentNode;
      } else {
        break;
      }
    }

    const viewportVisible =
      cs.display !== "none" &&
      cs.visibility !== "hidden" &&
      Number.parseFloat(cs.opacity || "1") > 0 &&
      right > 0 &&
      bottom > 0 &&
      left < window.innerWidth &&
      top < window.innerHeight &&
      right > left &&
      bottom > top;

    const styleKeys = [
      "display",
      "position",
      "visibility",
      "opacity",
      "zIndex",
      "overflow",
      "overflowX",
      "overflowY",
      "color",
      "backgroundColor",
      "fontSize",
      "fontFamily",
      "fontWeight",
      "pointerEvents",
      "cursor",
      "boxSizing",
      "transform",
    ] as const;
    const computedStyles: Record<string, string> = {};
    for (const key of styleKeys) {
      computedStyles[key] = cs[key];
    }

    let inputState: ElementInspection["inputState"] = { isFormControl: false };
    if (
      el instanceof HTMLInputElement ||
      el instanceof HTMLTextAreaElement ||
      el instanceof HTMLSelectElement
    ) {
      const isPassword = el instanceof HTMLInputElement && el.type.toLowerCase() === "password";
      inputState = {
        isFormControl: true,
        type: el instanceof HTMLInputElement ? el.type : el.tagName.toLowerCase(),
        value: isPassword ? (el.value.length > 0 ? "[REDACTED_PASSWORD]" : "") : el.value,
        ...(el instanceof HTMLInputElement ? { checked: el.checked } : {}),
        disabled: el.disabled,
        ...(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement
          ? { readOnly: el.readOnly, placeholder: el.placeholder }
          : {}),
        required: el.required,
        valid: el.validity.valid,
        validationMessage: el.validationMessage,
      };
    }

    const rawText = (el.textContent ?? "").replace(/\s+/g, " ").trim();
    return {
      tagName: el.tagName.toLowerCase(),
      id: el.id,
      classList: Array.from(el.classList),
      textPreview: rawText.slice(0, 160),
      boundingBox: {
        x: Math.round(rect.left * 100) / 100,
        y: Math.round(rect.top * 100) / 100,
        width: Math.round(rect.width * 100) / 100,
        height: Math.round(rect.height * 100) / 100,
      },
      viewportVisible,
      clippedByAncestors,
      scroll: {
        scrollTop: el.scrollTop,
        scrollLeft: el.scrollLeft,
        scrollWidth: el.scrollWidth,
        scrollHeight: el.scrollHeight,
        clientWidth: el.clientWidth,
        clientHeight: el.clientHeight,
        overflowX: cs.overflowX,
        overflowY: cs.overflowY,
        hasHorizontalOverflow: el.scrollWidth > el.clientWidth + 1,
        hasVerticalOverflow: el.scrollHeight > el.clientHeight + 1,
      },
      computedStyles,
      aria: {
        role: el.getAttribute("role"),
        label: el.getAttribute("aria-label"),
        labelledBy: el.getAttribute("aria-labelledby"),
        describedBy: el.getAttribute("aria-describedby"),
        disabled: el.getAttribute("aria-disabled"),
        expanded: el.getAttribute("aria-expanded"),
        checked: el.getAttribute("aria-checked"),
        selected: el.getAttribute("aria-selected"),
        invalid: el.getAttribute("aria-invalid"),
        hidden: el.getAttribute("aria-hidden"),
        tabIndex: el instanceof HTMLElement ? el.tabIndex : -1,
      },
      inputState,
    };
  });
}

function shouldIgnoreRequestUrl(url: string, patterns: readonly (string | RegExp)[]): boolean {
  for (const pattern of patterns) {
    if (typeof pattern === "string") {
      if (url.includes(pattern)) {
        return true;
      }
    } else {
      pattern.lastIndex = 0;
      if (pattern.test(url)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Smart page load wait that checks `domcontentloaded` / `load` and waits for a short
 * non-streaming network quiet window without hanging indefinitely on WebSockets or SSE streams.
 */
export async function waitForPageLoad(
  page: Page,
  options: WaitForPageLoadOptions = {},
): Promise<WaitForPageLoadResult> {
  const started = performance.now();
  const timeoutMs = options.timeoutMs ?? 15_000;
  const networkIdleMs = options.networkIdleMs ?? 300;
  const ignorePatterns = options.ignoreUrlPatterns ?? [];
  options.signal?.throwIfAborted();

  const remainingMs = (): number => Math.max(50, timeoutMs - (performance.now() - started));

  await page.waitForLoadState("domcontentloaded", { timeout: remainingMs() });
  options.signal?.throwIfAborted();

  if (options.waitUntilLoad !== false) {
    await page.waitForLoadState("load", { timeout: remainingMs() }).catch(() => {});
  }
  options.signal?.throwIfAborted();

  const inflight = new Set<Request>();
  const onRequest = (req: Request): void => {
    const resourceType = req.resourceType();
    if (resourceType === "websocket" || resourceType === "eventsource") {
      return;
    }
    if (shouldIgnoreRequestUrl(req.url(), ignorePatterns)) {
      return;
    }
    inflight.add(req);
  };
  const onFinished = (req: Request): void => {
    inflight.delete(req);
  };
  const onResponse = (res: Response): void => {
    inflight.delete(res.request());
  };

  page.on("request", onRequest);
  page.on("requestfinished", onFinished);
  page.on("requestfailed", onFinished);
  page.on("response", onResponse);

  let loaded = false;
  let rescheduler: (() => void) | null = null;
  try {
    await new Promise<void>((resolveWait, rejectWait) => {
      let idleTimer: ReturnType<typeof setTimeout> | null = null;
      const deadlineTimer = setTimeout(() => {
        if (idleTimer !== null) {
          clearTimeout(idleTimer);
        }
        resolveWait();
      }, remainingMs());

      const onAbort = (): void => {
        if (idleTimer !== null) {
          clearTimeout(idleTimer);
        }
        clearTimeout(deadlineTimer);
        rejectWait(options.signal?.reason ?? new Error("waitForPageLoad aborted"));
      };

      if (options.signal !== undefined) {
        if (options.signal.aborted) {
          onAbort();
          return;
        }
        options.signal.addEventListener("abort", onAbort, { once: true });
      }

      const scheduleIdleCheck = (): void => {
        if (idleTimer !== null) {
          clearTimeout(idleTimer);
          idleTimer = null;
        }
        if (inflight.size === 0) {
          idleTimer = setTimeout(() => {
            if (inflight.size === 0) {
              loaded = true;
              clearTimeout(deadlineTimer);
              options.signal?.removeEventListener("abort", onAbort);
              resolveWait();
            } else {
              scheduleIdleCheck();
            }
          }, networkIdleMs);
        }
      };

      rescheduler = (): void => scheduleIdleCheck();
      page.on("request", rescheduler);
      page.on("requestfinished", rescheduler);
      page.on("requestfailed", rescheduler);
      scheduleIdleCheck();
      deadlineTimer.unref?.();
    });
  } finally {
    page.off("request", onRequest);
    page.off("requestfinished", onFinished);
    page.off("requestfailed", onFinished);
    page.off("response", onResponse);
    if (rescheduler !== null) {
      page.off("request", rescheduler);
      page.off("requestfinished", rescheduler);
      page.off("requestfailed", rescheduler);
    }
  }

  const readyState = await page.evaluate(() => document.readyState).catch(() => "unknown");
  return {
    loaded: loaded || readyState === "complete",
    url: scrubSensitiveText(page.url()),
    readyState,
    elapsedMs: Math.round((performance.now() - started) * 100) / 100,
    pendingRequests: inflight.size,
  };
}

/**
 * Query bounded, navigation-surviving logs captured by an `ExecutorSession` or `PageLogCollector`.
 */
export function getLatestLogs(
  source: ExecutorSession | PageLogCollector,
  options: GetLatestLogsOptions = {},
): readonly FormattedLogEntry[] {
  const collector = source instanceof ExecutorSession ? source.logs : source;
  const levels =
    options.level === undefined
      ? null
      : new Set(Array.isArray(options.level) ? options.level : [options.level]);
  const sources =
    options.source === undefined
      ? null
      : new Set(Array.isArray(options.source) ? options.source : [options.source]);

  const filtered: CapturedPageLog[] = [];
  for (const entry of collector.all()) {
    if (options.sinceMs !== undefined && entry.timestampMs < options.sinceMs) {
      continue;
    }
    if (levels !== null && !levels.has(entry.level)) {
      continue;
    }
    if (sources !== null && !sources.has(entry.source)) {
      continue;
    }
    if (options.search !== undefined) {
      if (typeof options.search === "string") {
        if (!entry.text.toLowerCase().includes(options.search.toLowerCase())) {
          continue;
        }
      } else {
        options.search.lastIndex = 0;
        if (!options.search.test(entry.text)) {
          continue;
        }
      }
    }
    filtered.push(entry);
  }

  const folded: FormattedLogEntry[] = [];
  if (options.foldConsecutive === true) {
    for (const entry of filtered) {
      const prev = folded.at(-1);
      if (
        prev !== undefined &&
        prev.level === entry.level &&
        prev.source === entry.source &&
        prev.text === entry.text
      ) {
        folded[folded.length - 1] = {
          ...prev,
          timestampMs: entry.timestampMs,
          count: prev.count + 1,
        };
      } else {
        folded.push({ ...entry, count: 1 });
      }
    }
  } else {
    for (const entry of filtered) {
      folded.push({ ...entry, count: 1 });
    }
  }

  const limit = options.limit ?? 100;
  if (folded.length <= limit) {
    return folded;
  }
  return folded.slice(folded.length - limit);
}
