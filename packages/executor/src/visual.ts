// SPDX-License-Identifier: Apache-2.0

import {
  closeSync,
  fchmodSync,
  constants as fsConstants,
  fstatSync,
  ftruncateSync,
  lstatSync,
  mkdirSync,
  openSync,
  realpathSync,
  writeSync,
} from "node:fs";
import { dirname, isAbsolute, relative, resolve } from "node:path";
import type { CDPSession, Page } from "playwright-core";
import { getCDPSession } from "./devtools.ts";
import { resolveContainedArtifactPath } from "./security.ts";
import {
  captureAccessibilitySnapshot,
  type SnapshotRefTarget,
  type SnapshotResult,
} from "./snapshot.ts";

export interface Rect {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface ViewportMetrics {
  readonly width: number;
  readonly height: number;
  readonly devicePixelRatio: number;
  readonly scrollX: number;
  readonly scrollY: number;
}

export interface BadgeCandidate {
  readonly ref: string;
  readonly role: string;
  readonly name: string;
  readonly elementBox: Rect;
  readonly clippedBox: Rect | null;
  readonly clippedByAncestor: boolean;
}

export interface AccessibilityBadgePlacement {
  readonly ref: string;
  readonly role: string;
  readonly name: string;
  readonly elementBox: Rect;
  readonly visibleBox: Rect;
  readonly badgeBox: Rect;
  readonly clippedByAncestor: boolean;
  readonly clippedByViewport: boolean;
  readonly badgeCropped: boolean;
}

export interface CleanScreenshotOptions {
  readonly fullPage?: boolean;
  readonly clip?: Rect;
  /** Optional relative or contained absolute file path written inside `artifactsDir`. */
  readonly outputPath?: string;
  /** Contained artifact root required when `outputPath` is set. */
  readonly artifactsDir?: string;
  readonly cdpSessions?: WeakMap<Page, CDPSession>;
  readonly signal?: AbortSignal;
}

export interface LabeledScreenshotOptions extends CleanScreenshotOptions {
  /** Reuse an already-captured snapshot instead of taking a fresh one. */
  readonly snapshot?: SnapshotResult;
  /** Maximum number of labeled elements rendered (default 150). */
  readonly maxLabels?: number;
  /** Minimum pixel margin from viewport edges for badge placement (default 2). */
  readonly edgePadding?: number;
  /** Render crisp element highlight outlines in addition to ref badges (default true). */
  readonly showOutlines?: boolean;
}

export interface ScreenshotCaptureResult {
  readonly buffer: Buffer;
  readonly path?: string;
  readonly pixelWidth: number;
  readonly pixelHeight: number;
  readonly expectedPixelWidth: number;
  readonly expectedPixelHeight: number;
  readonly viewport: { readonly width: number; readonly height: number };
  readonly devicePixelRatio: number;
  readonly scrollOffset: { readonly x: number; readonly y: number };
  readonly dprDimensionMatch: boolean;
  readonly scrollPreserved: boolean;
}

export interface LabeledScreenshotResult extends ScreenshotCaptureResult {
  readonly badges: readonly AccessibilityBadgePlacement[];
  readonly clippedBadgeCount: number;
  readonly skippedOffscreenCount: number;
  readonly snapshot: SnapshotResult;
}

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;

/**
 * Parse exact pixel width and height from a PNG IHDR chunk without external dependencies.
 */
export function readPngDimensions(buffer: Uint8Array): {
  readonly width: number;
  readonly height: number;
} {
  if (buffer.length < 24) {
    throw new Error(`invalid PNG buffer: too short (${buffer.length} bytes)`);
  }
  for (let i = 0; i < PNG_SIGNATURE.length; i += 1) {
    if (buffer[i] !== PNG_SIGNATURE[i]) {
      throw new Error("invalid PNG signature");
    }
  }
  const chunkType = String.fromCharCode(
    buffer[12] ?? 0,
    buffer[13] ?? 0,
    buffer[14] ?? 0,
    buffer[15] ?? 0,
  );
  if (chunkType !== "IHDR") {
    throw new Error(`expected IHDR as first PNG chunk, found "${chunkType}"`);
  }
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const width = view.getUint32(16, false);
  const height = view.getUint32(20, false);
  return { width, height };
}

/**
 * Intersect two axis-aligned rectangles, returning `null` if the intersection is empty.
 */
export function intersectRects(a: Rect, b: Rect): Rect | null {
  const x1 = Math.max(a.x, b.x);
  const y1 = Math.max(a.y, b.y);
  const x2 = Math.min(a.x + a.width, b.x + b.width);
  const y2 = Math.min(a.y + a.height, b.y + b.height);
  const width = x2 - x1;
  const height = y2 - y1;
  if (width <= 0 || height <= 0) {
    return null;
  }
  return { x: x1, y: y1, width, height };
}

function rectsOverlap(a: Rect, b: Rect): boolean {
  return a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;
}

function clamp(val: number, min: number, max: number): number {
  if (max < min) {
    return min;
  }
  return Math.max(min, Math.min(max, val));
}

function isRectInsideViewport(
  rect: Rect,
  viewport: { readonly width: number; readonly height: number },
): boolean {
  return (
    rect.x >= 0 &&
    rect.y >= 0 &&
    rect.x + rect.width <= viewport.width + 0.01 &&
    rect.y + rect.height <= viewport.height + 0.01
  );
}

/**
 * Compute deterministic, collision-aware, viewport-clamped badge placements so badges
 * never clip at viewport edges and offscreen/overflow-clipped elements are omitted cleanly.
 */
export function computeBadgePlacements(
  candidates: readonly BadgeCandidate[],
  viewport: { readonly width: number; readonly height: number },
  options: {
    readonly padding?: number;
    readonly badgeHeight?: number;
    readonly charWidth?: number;
  } = {},
): {
  readonly placements: readonly AccessibilityBadgePlacement[];
  readonly clippedBadgeCount: number;
  readonly skippedOffscreenCount: number;
} {
  const padding = Math.max(0, options.padding ?? 2);
  const badgeHeight = options.badgeHeight ?? 16;
  const charWidth = options.charWidth ?? 7;
  const viewportRect: Rect = { x: 0, y: 0, width: viewport.width, height: viewport.height };

  const placements: AccessibilityBadgePlacement[] = [];
  const placedBadgeBoxes: Rect[] = [];
  let clippedBadgeCount = 0;
  let skippedOffscreenCount = 0;

  for (const candidate of candidates) {
    const sourceBox = candidate.clippedBox;
    if (sourceBox === null || sourceBox.width <= 0 || sourceBox.height <= 0) {
      skippedOffscreenCount += 1;
      continue;
    }

    const visibleBox = intersectRects(sourceBox, viewportRect);
    if (visibleBox === null || visibleBox.width < 2 || visibleBox.height < 2) {
      skippedOffscreenCount += 1;
      continue;
    }

    const clippedByViewport =
      visibleBox.width < sourceBox.width - 0.5 || visibleBox.height < sourceBox.height - 0.5;

    const maxAllowedWidth = Math.max(18, viewport.width - padding * 2);
    const badgeWidth = Math.min(
      Math.max(22, candidate.ref.length * charWidth + 10),
      maxAllowedWidth,
    );
    const maxX = Math.max(padding, viewport.width - badgeWidth - padding);
    const maxY = Math.max(padding, viewport.height - badgeHeight - padding);

    const anchorCandidates: readonly { readonly x: number; readonly y: number }[] = [
      // Prefer immediately above top-left of visible clipped element box.
      {
        x: clamp(visibleBox.x, padding, maxX),
        y: clamp(visibleBox.y - badgeHeight, padding, maxY),
      },
      // Inside top-left of visible box.
      { x: clamp(visibleBox.x + 1, padding, maxX), y: clamp(visibleBox.y + 1, padding, maxY) },
      // Top-right of visible box.
      {
        x: clamp(visibleBox.x + visibleBox.width - badgeWidth, padding, maxX),
        y: clamp(visibleBox.y, padding, maxY),
      },
      // Below bottom-left of visible box.
      {
        x: clamp(visibleBox.x, padding, maxX),
        y: clamp(visibleBox.y + visibleBox.height, padding, maxY),
      },
      // Shifted right along top edge.
      {
        x: clamp(visibleBox.x + badgeWidth + 3, padding, maxX),
        y: clamp(visibleBox.y, padding, maxY),
      },
      // Shifted down along left edge.
      {
        x: clamp(visibleBox.x, padding, maxX),
        y: clamp(visibleBox.y + badgeHeight + 3, padding, maxY),
      },
    ];

    let chosen: Rect = {
      x: Math.round(anchorCandidates[0]?.x ?? padding),
      y: Math.round(anchorCandidates[0]?.y ?? padding),
      width: badgeWidth,
      height: badgeHeight,
    };

    let foundClear = false;
    for (const pos of anchorCandidates) {
      const box: Rect = {
        x: Math.round(pos.x),
        y: Math.round(pos.y),
        width: badgeWidth,
        height: badgeHeight,
      };
      if (!placedBadgeBoxes.some((existing) => rectsOverlap(existing, box))) {
        chosen = box;
        foundClear = true;
        break;
      }
    }

    if (!foundClear) {
      // Try progressive horizontal/vertical nudges while strictly clamped inside viewport.
      for (let step = 1; step <= 6; step += 1) {
        const nudgedRight: Rect = {
          x: Math.round(clamp(chosen.x + step * (badgeWidth + 2), padding, maxX)),
          y: chosen.y,
          width: badgeWidth,
          height: badgeHeight,
        };
        if (!placedBadgeBoxes.some((existing) => rectsOverlap(existing, nudgedRight))) {
          chosen = nudgedRight;
          break;
        }
        const nudgedDown: Rect = {
          x: chosen.x,
          y: Math.round(clamp(chosen.y + step * (badgeHeight + 2), padding, maxY)),
          width: badgeWidth,
          height: badgeHeight,
        };
        if (!placedBadgeBoxes.some((existing) => rectsOverlap(existing, nudgedDown))) {
          chosen = nudgedDown;
          break;
        }
      }
    }

    const badgeCropped = !isRectInsideViewport(chosen, viewport);
    if (badgeCropped) {
      clippedBadgeCount += 1;
    }

    placedBadgeBoxes.push(chosen);
    placements.push({
      ref: candidate.ref,
      role: candidate.role,
      name: candidate.name,
      elementBox: candidate.elementBox,
      visibleBox,
      badgeBox: chosen,
      clippedByAncestor: candidate.clippedByAncestor,
      clippedByViewport,
      badgeCropped,
    });
  }

  return {
    placements,
    clippedBadgeCount,
    skippedOffscreenCount,
  };
}

/**
 * CSP-safe CSS injected via CDP inspector stylesheet (`CSS.createStyleSheet`) to hide
 * cursor, caret, and scrollbars without triggering layout reflow or CSP `style-src` errors.
 */
export function buildCleanCaptureCss(): string {
  return [
    "*, *::before, *::after {",
    "  caret-color: transparent !important;",
    "  cursor: none !important;",
    "}",
    "html, body, * {",
    "  scrollbar-width: none !important;",
    "}",
    "::-webkit-scrollbar {",
    "  width: 0 !important;",
    "  height: 0 !important;",
    "  display: none !important;",
    "}",
  ].join("\n");
}

function roleColorHex(role: string): string {
  switch (role) {
    case "button":
      return "#1d4ed8";
    case "link":
      return "#6d28d9";
    case "textbox":
    case "searchbox":
    case "combobox":
    case "spinbutton":
      return "#047857";
    case "checkbox":
    case "radio":
    case "switch":
      return "#b45309";
    case "tab":
    case "menuitem":
      return "#be185d";
    default:
      return "#1e293b";
  }
}

/**
 * Build a complete CSP-safe CDP inspector stylesheet positioning all overlay outlines and
 * ref badges via `data-*` attribute selectors (zero inline `style` attributes required).
 *
 * Viewport mode (`fullPage: false` / omitted) uses a `position: fixed` `100vw x 100vh`
 * overlay; `fullPage: true` roots a `position: absolute` overlay at `(0, 0)` sized to the
 * document so below-fold badges render cleanly without expanding scroll dimensions.
 */
export function buildBadgeOverlayCss(
  placements: readonly AccessibilityBadgePlacement[],
  options: {
    readonly includeCleanCss?: boolean;
    readonly showOutlines?: boolean;
    readonly fullPage?: boolean;
    readonly documentSize?: { readonly width: number; readonly height: number };
  } = {},
): string {
  const rules: string[] = [];
  if (options.includeCleanCss !== false) {
    rules.push(buildCleanCaptureCss());
  }

  const fullPage = options.fullPage === true;
  if (fullPage) {
    const widthRule =
      options.documentSize !== undefined
        ? `  width: ${Math.max(1, Math.round(options.documentSize.width))}px !important;`
        : "  width: 100% !important;";
    const heightRule =
      options.documentSize !== undefined
        ? `  height: ${Math.max(1, Math.round(options.documentSize.height))}px !important;`
        : "  height: 100% !important;";
    rules.push(
      '[data-oxi-a11y-overlay="1"] {',
      "  position: absolute !important;",
      "  left: 0 !important;",
      "  top: 0 !important;",
      widthRule,
      heightRule,
      "  pointer-events: none !important;",
      "  z-index: 2147483647 !important;",
      "  margin: 0 !important;",
      "  padding: 0 !important;",
      "  border: 0 !important;",
      "  overflow: hidden !important;",
      "  background: transparent !important;",
      "  contain: layout style paint !important;",
      "}",
      "[data-oxi-a11y-box] {",
      "  position: absolute !important;",
      "  box-sizing: border-box !important;",
      "  pointer-events: none !important;",
      "  margin: 0 !important;",
      "  padding: 0 !important;",
      "  background: transparent !important;",
      "  border-radius: 2px !important;",
      "}",
      "[data-oxi-a11y-badge] {",
      "  position: absolute !important;",
      "  box-sizing: border-box !important;",
      "  pointer-events: none !important;",
      "  margin: 0 !important;",
      "  padding: 0 3px !important;",
      "  display: flex !important;",
      "  align-items: center !important;",
      "  justify-content: center !important;",
      "  font: 700 11px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace !important;",
      "  color: #ffffff !important;",
      "  border: 1px solid #ffffff !important;",
      "  border-radius: 3px !important;",
      "  white-space: nowrap !important;",
      "  overflow: hidden !important;",
      "  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.35) !important;",
      "}",
    );
  } else {
    rules.push(
      '[data-oxi-a11y-overlay="1"] {',
      "  position: fixed !important;",
      "  inset: 0 !important;",
      "  width: 100vw !important;",
      "  height: 100vh !important;",
      "  pointer-events: none !important;",
      "  z-index: 2147483647 !important;",
      "  margin: 0 !important;",
      "  padding: 0 !important;",
      "  border: 0 !important;",
      "  overflow: hidden !important;",
      "  background: transparent !important;",
      "  contain: layout style paint !important;",
      "}",
      "[data-oxi-a11y-box] {",
      "  position: fixed !important;",
      "  box-sizing: border-box !important;",
      "  pointer-events: none !important;",
      "  margin: 0 !important;",
      "  padding: 0 !important;",
      "  background: transparent !important;",
      "  border-radius: 2px !important;",
      "}",
      "[data-oxi-a11y-badge] {",
      "  position: fixed !important;",
      "  box-sizing: border-box !important;",
      "  pointer-events: none !important;",
      "  margin: 0 !important;",
      "  padding: 0 3px !important;",
      "  display: flex !important;",
      "  align-items: center !important;",
      "  justify-content: center !important;",
      "  font: 700 11px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace !important;",
      "  color: #ffffff !important;",
      "  border: 1px solid #ffffff !important;",
      "  border-radius: 3px !important;",
      "  white-space: nowrap !important;",
      "  overflow: hidden !important;",
      "  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.35) !important;",
      "}",
    );
  }

  const showOutlines = options.showOutlines !== false;
  for (const placement of placements) {
    const color = roleColorHex(placement.role);
    const ref = placement.ref;
    if (showOutlines) {
      const vb = placement.visibleBox;
      rules.push(
        `[data-oxi-a11y-box="${ref}"] {`,
        `  left: ${Math.round(vb.x)}px !important;`,
        `  top: ${Math.round(vb.y)}px !important;`,
        `  width: ${Math.max(1, Math.round(vb.width))}px !important;`,
        `  height: ${Math.max(1, Math.round(vb.height))}px !important;`,
        `  border: 1.5px solid ${color} !important;`,
        "}",
      );
    }
    const bb = placement.badgeBox;
    rules.push(
      `[data-oxi-a11y-badge="${ref}"] {`,
      `  left: ${Math.round(bb.x)}px !important;`,
      `  top: ${Math.round(bb.y)}px !important;`,
      `  width: ${Math.round(bb.width)}px !important;`,
      `  height: ${Math.round(bb.height)}px !important;`,
      `  background: ${color} !important;`,
      "}",
    );
  }

  return rules.join("\n");
}

function translateRect(rect: Rect, dx: number, dy: number): Rect {
  return {
    x: rect.x + dx,
    y: rect.y + dy,
    width: rect.width,
    height: rect.height,
  };
}

/**
 * Translate viewport-relative badge candidates into full-document coordinates for
 * `fullPage: true` labeled screenshot captures.
 */
export function translateCandidatesToDocument(
  candidates: readonly BadgeCandidate[],
  scrollOffset: { readonly x: number; readonly y: number },
): readonly BadgeCandidate[] {
  if (scrollOffset.x === 0 && scrollOffset.y === 0) {
    return candidates;
  }
  return candidates.map((candidate) => ({
    ...candidate,
    elementBox: translateRect(candidate.elementBox, scrollOffset.x, scrollOffset.y),
    clippedBox:
      candidate.clippedBox !== null
        ? translateRect(candidate.clippedBox, scrollOffset.x, scrollOffset.y)
        : null,
  }));
}

async function readViewportMetrics(page: Page): Promise<ViewportMetrics> {
  return await page.evaluate(() => ({
    width: window.innerWidth,
    height: window.innerHeight,
    devicePixelRatio: window.devicePixelRatio || 1,
    scrollX: window.scrollX,
    scrollY: window.scrollY,
  }));
}

async function readDocumentDimensions(
  page: Page,
  viewport: { readonly width: number; readonly height: number },
): Promise<{ readonly width: number; readonly height: number }> {
  const docSize = await page.evaluate(() => ({
    scrollWidth: document.documentElement?.scrollWidth ?? 0,
    scrollHeight: document.documentElement?.scrollHeight ?? 0,
  }));
  return {
    width: Math.max(viewport.width, docSize.scrollWidth),
    height: Math.max(viewport.height, docSize.scrollHeight),
  };
}

async function withInspectorStyleSheet<T>(
  cdp: CDPSession,
  cssText: string,
  fn: (updateStyleSheet: (nextCssText: string) => Promise<void>) => Promise<T>,
): Promise<T> {
  await cdp.send("DOM.enable");
  await cdp.send("CSS.enable");
  const frameTree = await cdp.send("Page.getFrameTree");
  const { styleSheetId } = await cdp.send("CSS.createStyleSheet", {
    frameId: frameTree.frameTree.frame.id,
  });
  const updateStyleSheet = async (nextCssText: string): Promise<void> => {
    await cdp.send("CSS.setStyleSheetText", { styleSheetId, text: nextCssText });
  };
  try {
    await updateStyleSheet(cssText);
    return await fn(updateStyleSheet);
  } finally {
    await cdp.send("CSS.setStyleSheetText", { styleSheetId, text: "" }).catch(() => {});
  }
}

/**
 * Create exclusively or overwrite the same single-link regular file. On POSIX,
 * verify ownership and make the descriptor private before replacing any bytes.
 */
export function writeFileNoFollow(filePath: string, buffer: Uint8Array): void {
  const existing = lstatSync(filePath, { bigint: true, throwIfNoEntry: false });
  if (existing !== undefined && !existing.isFile()) {
    throw new Error("artifact target must be a regular file");
  }
  // Avoid blocking if a FIFO is substituted between lstat and open.
  const flags =
    fsConstants.O_WRONLY |
    (fsConstants.O_NOFOLLOW ?? 0) |
    (fsConstants.O_NONBLOCK ?? 0) |
    (existing === undefined ? fsConstants.O_CREAT | fsConstants.O_EXCL : 0);
  const fd = openSync(filePath, flags, 0o600);
  try {
    const opened = fstatSync(fd, { bigint: true });
    if (
      !opened.isFile() ||
      opened.nlink !== 1n ||
      (existing !== undefined && (opened.dev !== existing.dev || opened.ino !== existing.ino))
    ) {
      throw new Error("artifact target must be the same single-link regular file");
    }
    if (process.platform !== "win32") {
      if (process.geteuid === undefined || opened.uid !== BigInt(process.geteuid())) {
        throw new Error("artifact target must be owned by the executor");
      }
      fchmodSync(fd, 0o600);
      if ((fstatSync(fd).mode & 0o7777) !== 0o600) {
        throw new Error("artifact target permissions must be private");
      }
    }
    ftruncateSync(fd, 0);
    let offset = 0;
    while (offset < buffer.length) {
      const written = writeSync(fd, buffer, offset, buffer.length - offset);
      if (written <= 0) {
        throw new Error("short write while persisting screenshot artifact");
      }
      offset += written;
    }
  } finally {
    closeSync(fd);
  }
}

function normalizeArtifactOutputPath(artifactsDir: string, outputPath: string): string {
  if (
    !isAbsolute(outputPath) ||
    outputPath.includes("\0") ||
    artifactsDir.length === 0 ||
    artifactsDir.includes("\0")
  ) {
    return outputPath;
  }
  const realRoot = realpathSync(artifactsDir);
  const relFromReal = relative(realRoot, outputPath);
  if (
    relFromReal.length > 0 &&
    !relFromReal.startsWith("..") &&
    relFromReal !== ".." &&
    !isAbsolute(relFromReal)
  ) {
    return relFromReal;
  }
  const lexicalRoot = resolve(artifactsDir);
  if (lexicalRoot !== realRoot) {
    const relFromLexical = relative(lexicalRoot, outputPath);
    if (
      relFromLexical.length > 0 &&
      !relFromLexical.startsWith("..") &&
      relFromLexical !== ".." &&
      !isAbsolute(relFromLexical)
    ) {
      return relFromLexical;
    }
  }
  throw new Error("artifact path escapes session boundary");
}

function writeArtifactIfRequested(
  buffer: Buffer,
  options: { readonly outputPath?: string; readonly artifactsDir?: string },
): string | undefined {
  if (options.outputPath === undefined) {
    return undefined;
  }
  if (options.artifactsDir === undefined) {
    throw new Error("artifactsDir is required when outputPath is specified");
  }
  const normalizedOutputPath = normalizeArtifactOutputPath(
    options.artifactsDir,
    options.outputPath,
  );
  const contained = resolveContainedArtifactPath(options.artifactsDir, normalizedOutputPath);
  // The containment resolver follows even in-root leaf links. Reject them
  // before creating directories or handing a resolved referent to the writer.
  const requested = resolve(realpathSync(options.artifactsDir), normalizedOutputPath);
  if (
    requested !== contained ||
    lstatSync(requested, { throwIfNoEntry: false })?.isSymbolicLink()
  ) {
    throw new Error("artifact output must not use symlinks");
  }
  mkdirSync(dirname(contained), { recursive: true });
  const verified = resolveContainedArtifactPath(options.artifactsDir, normalizedOutputPath);
  if (verified !== contained) {
    throw new Error("artifact path changed during resolution");
  }
  writeFileNoFollow(verified, buffer);
  return verified;
}

/**
 * Capture a clean high-fidelity screenshot using CSP-safe CDP inspector CSS to hide cursor,
 * caret, and scrollbars, verifying exact `viewport * DPR` PNG pixel dimensions and scroll preservation.
 */
export async function captureCleanScreenshot(
  page: Page,
  options: CleanScreenshotOptions = {},
): Promise<ScreenshotCaptureResult> {
  options.signal?.throwIfAborted();
  const cdp = await getCDPSession(page, options.cdpSessions);
  const before = await readViewportMetrics(page);

  const buffer = await withInspectorStyleSheet(cdp, buildCleanCaptureCss(), async () => {
    options.signal?.throwIfAborted();
    return await page.screenshot({
      scale: "device",
      animations: "disabled",
      caret: "hide",
      fullPage: options.fullPage ?? false,
      ...(options.clip !== undefined ? { clip: options.clip } : {}),
    });
  });

  const after = await readViewportMetrics(page);
  const { width: pixelWidth, height: pixelHeight } = readPngDimensions(buffer);

  let expectedCssWidth = before.width;
  let expectedCssHeight = before.height;
  if (options.clip !== undefined) {
    expectedCssWidth = options.clip.width;
    expectedCssHeight = options.clip.height;
  } else if (options.fullPage === true) {
    const docSize = await page.evaluate(() => ({
      width: Math.max(document.documentElement.scrollWidth, window.innerWidth),
      height: Math.max(document.documentElement.scrollHeight, window.innerHeight),
    }));
    expectedCssWidth = docSize.width;
    expectedCssHeight = docSize.height;
  }

  const expectedPixelWidth = Math.round(expectedCssWidth * before.devicePixelRatio);
  const expectedPixelHeight = Math.round(expectedCssHeight * before.devicePixelRatio);
  const dprDimensionMatch =
    Math.abs(pixelWidth - expectedPixelWidth) <= 1 &&
    Math.abs(pixelHeight - expectedPixelHeight) <= 1;
  const scrollPreserved =
    Math.abs(after.scrollX - before.scrollX) <= 1 && Math.abs(after.scrollY - before.scrollY) <= 1;

  const savedPath = writeArtifactIfRequested(buffer, options);

  return {
    buffer,
    ...(savedPath !== undefined ? { path: savedPath } : {}),
    pixelWidth,
    pixelHeight,
    expectedPixelWidth,
    expectedPixelHeight,
    viewport: { width: before.width, height: before.height },
    devicePixelRatio: before.devicePixelRatio,
    scrollOffset: { x: before.scrollX, y: before.scrollY },
    dprDimensionMatch,
    scrollPreserved,
  };
}

interface MeasuredBoxPayload {
  readonly elementBox: Rect;
  readonly clippedBox: Rect | null;
  readonly clippedByAncestor: boolean;
}

const MEASURE_ELEMENT_CLIPPED_BOX_FN = `function() {
  const el = this;
  if (!(el instanceof Element)) return null;
  const style = window.getComputedStyle(el);
  if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity || "1") === 0) {
    return null;
  }
  const rect = el.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return null;

  let left = rect.left;
  let top = rect.top;
  let right = rect.right;
  let bottom = rect.bottom;
  let clippedByAncestor = false;

  let node = el.parentNode;
  while (node) {
    if (node instanceof ShadowRoot) {
      node = node.host;
      continue;
    }
    if (node instanceof Element) {
      const cs = window.getComputedStyle(node);
      const ovX = cs.overflowX;
      const ovY = cs.overflowY;
      const clipsX = ovX === "hidden" || ovX === "clip" || ovX === "scroll" || ovX === "auto";
      const clipsY = ovY === "hidden" || ovY === "clip" || ovY === "scroll" || ovY === "auto";
      if (clipsX || clipsY) {
        const ar = node.getBoundingClientRect();
        if (clipsX) {
          const nextLeft = Math.max(left, ar.left);
          const nextRight = Math.min(right, ar.right);
          if (nextLeft > left + 0.5 || nextRight < right - 0.5) clippedByAncestor = true;
          left = nextLeft;
          right = nextRight;
        }
        if (clipsY) {
          const nextTop = Math.max(top, ar.top);
          const nextBottom = Math.min(bottom, ar.bottom);
          if (nextTop > top + 0.5 || nextBottom < bottom - 0.5) clippedByAncestor = true;
          top = nextTop;
          bottom = nextBottom;
        }
      }
      node = node.parentNode;
    } else {
      break;
    }
  }

  const cw = right - left;
  const ch = bottom - top;
  return {
    elementBox: { x: rect.left, y: rect.top, width: rect.width, height: rect.height },
    clippedBox: cw > 0 && ch > 0 ? { x: left, y: top, width: cw, height: ch } : null,
    clippedByAncestor
  };
}`;

const MEASURE_CANDIDATE_BATCH_SIZE = 24;

async function measureSnapshotCandidates(
  cdp: CDPSession,
  snapshot: SnapshotResult,
  maxLabels: number,
  mainFrameUrl: string,
  signal?: AbortSignal,
): Promise<BadgeCandidate[]> {
  signal?.throwIfAborted();
  if (maxLabels <= 0) {
    return [];
  }

  const eligibleTargets: SnapshotRefTarget[] = [];
  for (const target of snapshot.refs.values()) {
    if (target.backendDOMNodeId === undefined) {
      continue;
    }
    // Skip child-frame backendNodeIds whose coordinates live in another frame's viewport.
    if (target.frameUrl !== undefined && target.frameUrl !== mainFrameUrl) {
      continue;
    }
    eligibleTargets.push(target);
  }

  if (eligibleTargets.length === 0) {
    return [];
  }

  const candidates: BadgeCandidate[] = [];
  const pendingReleases: Promise<unknown>[] = [];
  const isAborted = (): boolean => signal?.aborted === true;

  const measureTarget = async (target: SnapshotRefTarget): Promise<BadgeCandidate | null> => {
    const backendNodeId = target.backendDOMNodeId;
    if (backendNodeId === undefined || isAborted()) {
      return null;
    }
    try {
      const resolved = await cdp.send("DOM.resolveNode", { backendNodeId });
      const objectId = resolved.object.objectId;
      if (objectId === undefined) {
        return null;
      }
      try {
        if (isAborted()) {
          return null;
        }
        const call = await cdp.send("Runtime.callFunctionOn", {
          objectId,
          functionDeclaration: MEASURE_ELEMENT_CLIPPED_BOX_FN,
          returnByValue: true,
        });
        const value = call.result.value as MeasuredBoxPayload | null | undefined;
        if (value === null || value === undefined) {
          return null;
        }
        return {
          ref: target.ref,
          role: target.role,
          name: target.name,
          elementBox: value.elementBox,
          clippedBox: value.clippedBox,
          clippedByAncestor: value.clippedByAncestor,
        };
      } finally {
        pendingReleases.push(cdp.send("Runtime.releaseObject", { objectId }).catch(() => {}));
      }
    } catch {
      // Element may have been detached between snapshot and screenshot.
      return null;
    }
  };

  try {
    let cursor = 0;
    while (cursor < eligibleTargets.length && candidates.length < maxLabels) {
      signal?.throwIfAborted();
      const remaining = maxLabels - candidates.length;
      const batchSize = Math.min(MEASURE_CANDIDATE_BATCH_SIZE, remaining);
      const batch = eligibleTargets.slice(cursor, cursor + batchSize);
      cursor += batch.length;

      const measured = await Promise.all(batch.map(measureTarget));
      signal?.throwIfAborted();
      for (const candidate of measured) {
        if (candidate !== null) {
          candidates.push(candidate);
          if (candidates.length >= maxLabels) {
            break;
          }
        }
      }
    }
  } finally {
    if (pendingReleases.length > 0) {
      await Promise.allSettled(pendingReleases);
    }
  }

  return candidates;
}

/**
 * Capture a high-fidelity screenshot overlaid with CSP/Trusted-Types-safe `e1..eN`
 * accessibility badges positioned via CDP inspector CSS, preserving viewport, DPR,
 * scroll offset, and element clipping with zero cropped-badge artifacts.
 */
export async function screenshotWithAccessibilityLabels(
  page: Page,
  options: LabeledScreenshotOptions = {},
): Promise<LabeledScreenshotResult> {
  options.signal?.throwIfAborted();
  const cdp = await getCDPSession(page, options.cdpSessions);
  const snapshot =
    options.snapshot ??
    (await captureAccessibilitySnapshot(page, {
      ...(options.cdpSessions !== undefined ? { cdpSessions: options.cdpSessions } : {}),
      ...(options.signal !== undefined ? { signal: options.signal } : {}),
    }));

  const fullPage = options.fullPage === true;
  const maxLabels = options.maxLabels ?? 150;
  const showOutlines = options.showOutlines !== false;

  // Apply scrollbar-hiding clean capture CSS BEFORE measuring viewport & element boxes so
  // right-edge fixed/sticky badges do not shift left once scrollbars disappear.
  const captured = await withInspectorStyleSheet(
    cdp,
    buildCleanCaptureCss(),
    async (updateStyleSheet) => {
      options.signal?.throwIfAborted();
      const measuredBefore = await readViewportMetrics(page);
      const measuredBounds = fullPage
        ? await readDocumentDimensions(page, {
            width: measuredBefore.width,
            height: measuredBefore.height,
          })
        : { width: measuredBefore.width, height: measuredBefore.height };
      const rawCandidates = await measureSnapshotCandidates(
        cdp,
        snapshot,
        maxLabels,
        page.url(),
        options.signal,
      );
      const candidates = fullPage
        ? translateCandidatesToDocument(rawCandidates, {
            x: measuredBefore.scrollX,
            y: measuredBefore.scrollY,
          })
        : rawCandidates;
      const computed = computeBadgePlacements(
        candidates,
        measuredBounds,
        options.edgePadding !== undefined ? { padding: options.edgePadding } : {},
      );

      const overlayCss = buildBadgeOverlayCss(computed.placements, {
        includeCleanCss: true,
        showOutlines,
        fullPage,
        ...(fullPage ? { documentSize: measuredBounds } : {}),
      });
      await updateStyleSheet(overlayCss);

      const refsToRender = computed.placements.map((p) => p.ref);

      // Build overlay using createElement + textContent ONLY (Trusted Types & strict CSP safe).
      await page.evaluate(
        ({
          refs,
          renderOutlines,
        }: {
          readonly refs: readonly string[];
          readonly renderOutlines: boolean;
        }) => {
          const existing = document.querySelector('[data-oxi-a11y-overlay="1"]');
          if (existing !== null) {
            existing.remove();
          }
          const root = document.createElement("div");
          root.setAttribute("data-oxi-a11y-overlay", "1");
          root.setAttribute("aria-hidden", "true");
          for (const ref of refs) {
            if (renderOutlines) {
              const box = document.createElement("div");
              box.setAttribute("data-oxi-a11y-box", ref);
              root.appendChild(box);
            }
            const badge = document.createElement("div");
            badge.setAttribute("data-oxi-a11y-badge", ref);
            badge.textContent = ref;
            root.appendChild(badge);
          }
          (document.documentElement ?? document.body).appendChild(root);
        },
        { refs: refsToRender, renderOutlines: showOutlines },
      );

      try {
        options.signal?.throwIfAborted();
        const pngBuffer = await page.screenshot({
          scale: "device",
          animations: "disabled",
          caret: "hide",
          fullPage: options.fullPage ?? false,
          ...(options.clip !== undefined ? { clip: options.clip } : {}),
        });
        return {
          buffer: pngBuffer,
          before: measuredBefore,
          captureBounds: measuredBounds,
          placements: computed.placements,
          clippedBadgeCount: computed.clippedBadgeCount,
          skippedOffscreenCount: computed.skippedOffscreenCount,
        };
      } finally {
        await page
          .evaluate(() => {
            document.querySelector('[data-oxi-a11y-overlay="1"]')?.remove();
          })
          .catch(() => {});
      }
    },
  );
  const { buffer, before, captureBounds, placements, clippedBadgeCount, skippedOffscreenCount } =
    captured;

  const after = await readViewportMetrics(page);
  const { width: pixelWidth, height: pixelHeight } = readPngDimensions(buffer);
  const expectedCssWidth = options.clip?.width ?? (fullPage ? captureBounds.width : before.width);
  const expectedCssHeight =
    options.clip?.height ?? (fullPage ? captureBounds.height : before.height);
  const expectedPixelWidth = Math.round(expectedCssWidth * before.devicePixelRatio);
  const expectedPixelHeight = Math.round(expectedCssHeight * before.devicePixelRatio);
  const dprDimensionMatch =
    Math.abs(pixelWidth - expectedPixelWidth) <= 1 &&
    Math.abs(pixelHeight - expectedPixelHeight) <= 1;
  const scrollPreserved =
    Math.abs(after.scrollX - before.scrollX) <= 1 && Math.abs(after.scrollY - before.scrollY) <= 1;

  const savedPath = writeArtifactIfRequested(buffer, options);

  return {
    buffer,
    ...(savedPath !== undefined ? { path: savedPath } : {}),
    pixelWidth,
    pixelHeight,
    expectedPixelWidth,
    expectedPixelHeight,
    viewport: { width: before.width, height: before.height },
    devicePixelRatio: before.devicePixelRatio,
    scrollOffset: { x: before.scrollX, y: before.scrollY },
    dprDimensionMatch,
    scrollPreserved,
    badges: placements,
    clippedBadgeCount,
    skippedOffscreenCount,
    snapshot,
  };
}
