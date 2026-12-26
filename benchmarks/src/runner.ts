// SPDX-License-Identifier: Apache-2.0

import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  assertSandboxedChromiumLaunch,
  captureAccessibilitySnapshot,
  captureCleanScreenshot,
  chromium,
  createSmartDiff,
  getPageMarkdown,
  type IsolatedBrowserHandle,
  launchIsolatedSandboxedBrowser,
  probeSandboxedBrowserAvailability,
  readPngDimensions,
  refToLocator,
  screenshotWithAccessibilityLabels,
  waitForPageLoad,
} from "../../packages/executor/src/index.ts";
import {
  buildDocsMarkdownFixtureHtml,
  evaluateMarkdownFidelity,
  extractStaticHtmlMarkdownBaseline,
  type FixtureServer,
  type MarkdownFidelityEvaluation,
  startFixtureServer,
} from "./fixtures.ts";
import { loadOptionalMdream } from "./markdown-eval.ts";

export const BENCHMARK_SCENARIOS = [
  "synthetic-form-and-validation",
  "high-dpr-scroll-and-clipping-screenshot",
  "shadow-dom-and-oopif-snapshot-fidelity",
  "parallel-multi-session-cleanup",
  "disconnect-reconnect-and-offline-doctor",
  "markdown-extraction-pure-dom-vs-mdream",
] as const;

export type BenchmarkScenarioId = (typeof BENCHMARK_SCENARIOS)[number];
export type BenchmarkToolId = "oxi-browser-use" | "playwriter" | "playwright-core";
export type BenchmarkOutcomeStatus = "passed" | "failed" | "skipped";

export interface BenchmarkScenarioMetric {
  readonly scenario: string;
  readonly tool: BenchmarkToolId;
  readonly status: BenchmarkOutcomeStatus;
  readonly skipReason?: string;
  readonly taskSucceeded: boolean;
  readonly screenshotFidelityPass: boolean;
  readonly viewportDprMismatch: boolean;
  readonly clippedBadgeCount: number;
  readonly scrollOffsetPreserved: boolean;
  readonly snapshotTokensApprox: number;
  readonly snapshotFidelityScore: number;
  readonly markdownFidelityScore?: number;
  readonly markdownTokenReductionPct?: number;
  readonly actionErrors: number;
  readonly actionTotal: number;
  readonly actionErrorRate: number;
  readonly latencyMs: number;
  readonly p50LatencyMs: number;
  readonly p95LatencyMs: number;
  readonly peakRssMiB: number;
  readonly survivingOwnedTabs: number;
  readonly reconnectRecovered: boolean;
  readonly notes?: string;
}

export interface MarkdownComparisonSummary {
  readonly pureDomLive?: MarkdownFidelityEvaluation;
  readonly staticHtmlBaseline: MarkdownFidelityEvaluation;
  readonly innerTextBaseline?: MarkdownFidelityEvaluation;
  readonly playwriterReadability?: MarkdownFidelityEvaluation;
  readonly mdreamMinimal?: MarkdownFidelityEvaluation;
  readonly mdreamVersion?: string;
  readonly recommendation: string;
}

export interface ToolAggregateSummary {
  readonly tool: BenchmarkToolId;
  readonly available: boolean;
  readonly version?: string;
  readonly unavailableReason?: string;
  readonly passed: number;
  readonly failed: number;
  readonly skipped: number;
  readonly taskSuccessRate: number;
  readonly visualFidelityPassRate: number;
  readonly avgSnapshotTokens: number;
  readonly actionErrorRate: number;
  readonly p50LatencyMs: number;
  readonly p95LatencyMs: number;
  readonly peakRssMiB: number;
  readonly totalSurvivingOwnedTabs: number;
  readonly reconnectRecovered: boolean;
}

export interface BenchmarkReport {
  readonly suite: "oxi-browser-use-benchmarks";
  readonly generatedAt: string;
  readonly sandboxEnforced: true;
  readonly browserChannel: string | null;
  readonly iterations: number;
  readonly scenarios: readonly BenchmarkScenarioId[];
  readonly results: readonly BenchmarkScenarioMetric[];
  readonly aggregates: readonly ToolAggregateSummary[];
  readonly markdownEvaluation: MarkdownComparisonSummary;
}

export interface BenchmarkRunContext {
  readonly fixtureUrl: string;
  readonly iterations: number;
  readonly browserChannel: string | null;
}

export interface BenchmarkToolAdapter {
  readonly tool: BenchmarkToolId;
  isAvailable(): Promise<{
    readonly available: boolean;
    readonly version?: string;
    readonly reason?: string;
  }>;
  runScenario(
    scenario: BenchmarkScenarioId,
    ctx: BenchmarkRunContext,
  ): Promise<BenchmarkScenarioMetric>;
}

/**
 * Compute linear-interpolated percentile (e.g. `0.5` for p50, `0.95` for p95).
 */
export function computePercentile(values: readonly number[], percentile: number): number {
  if (values.length === 0) {
    return 0;
  }
  const sorted = values.toSorted((a, b) => a - b);
  const clamped = Math.max(0, Math.min(1, percentile));
  const idx = (sorted.length - 1) * clamped;
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  const loVal = sorted[lo] ?? 0;
  const hiVal = sorted[hi] ?? loVal;
  if (lo === hi) {
    return Math.round(loVal * 100) / 100;
  }
  return Math.round((loVal + (hiVal - loVal) * (idx - lo)) * 100) / 100;
}

function currentRssMiB(): number {
  return Math.round((process.memoryUsage().rss / (1024 * 1024)) * 100) / 100;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function readPackageVersionSafe(pkgJsonPath: string): string | undefined {
  if (!existsSync(pkgJsonPath)) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
    if (isRecord(parsed) && typeof parsed.version === "string" && parsed.version.length > 0) {
      return parsed.version;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function skippedMetric(
  scenario: BenchmarkScenarioId,
  tool: BenchmarkToolId,
  reason: string,
): BenchmarkScenarioMetric {
  return {
    scenario,
    tool,
    status: "skipped",
    skipReason: reason,
    taskSucceeded: false,
    screenshotFidelityPass: false,
    viewportDprMismatch: false,
    clippedBadgeCount: 0,
    scrollOffsetPreserved: true,
    snapshotTokensApprox: 0,
    snapshotFidelityScore: 0,
    actionErrors: 0,
    actionTotal: 0,
    actionErrorRate: 0,
    latencyMs: 0,
    p50LatencyMs: 0,
    p95LatencyMs: 0,
    peakRssMiB: currentRssMiB(),
    survivingOwnedTabs: 0,
    reconnectRecovered: false,
  };
}

async function runWithSandboxedBrowser<T>(
  fn: (handle: IsolatedBrowserHandle) => Promise<T>,
  opts: {
    readonly viewport?: { readonly width: number; readonly height: number };
    readonly deviceScaleFactor?: number;
  } = {},
): Promise<T> {
  const handle = await launchIsolatedSandboxedBrowser({
    headless: true,
    autoDetectChannel: true,
    ...(opts.viewport !== undefined ? { viewport: opts.viewport } : {}),
    ...(opts.deviceScaleFactor !== undefined ? { deviceScaleFactor: opts.deviceScaleFactor } : {}),
  });
  try {
    return await fn(handle);
  } finally {
    await handle.close();
  }
}

/**
 * Primary adapter exercising `packages/executor` helpers end-to-end against isolated Chromium.
 */
export class OxiBrowserUseAdapter implements BenchmarkToolAdapter {
  readonly tool = "oxi-browser-use" as const;
  private latestPureDomMarkdown: MarkdownFidelityEvaluation | undefined;

  getLatestMarkdownEval(): MarkdownFidelityEvaluation | undefined {
    return this.latestPureDomMarkdown;
  }

  async isAvailable(): Promise<{
    readonly available: boolean;
    readonly version?: string;
    readonly reason?: string;
  }> {
    const probe = await probeSandboxedBrowserAvailability();
    if (probe.available) {
      return { available: true, version: "0.1.11" };
    }
    return { available: false, reason: probe.reason };
  }

  async runScenario(
    scenario: BenchmarkScenarioId,
    ctx: BenchmarkRunContext,
  ): Promise<BenchmarkScenarioMetric> {
    if (ctx.browserChannel === null) {
      return skippedMetric(
        scenario,
        this.tool,
        "no sandbox-capable Chromium channel available on this host",
      );
    }

    const latencies: number[] = [];
    let peakRss = currentRssMiB();
    let lastMetric: BenchmarkScenarioMetric | null = null;

    for (let iter = 0; iter < ctx.iterations; iter += 1) {
      const t0 = performance.now();
      const single = await this.runSingleIteration(scenario, ctx.fixtureUrl);
      const elapsed = Math.round((performance.now() - t0) * 100) / 100;
      latencies.push(elapsed);
      peakRss = Math.max(peakRss, single.peakRssMiB, currentRssMiB());
      lastMetric = single;
    }

    if (lastMetric === null) {
      return skippedMetric(scenario, this.tool, "zero iterations configured");
    }

    const p50 = computePercentile(latencies, 0.5);
    const p95 = computePercentile(latencies, 0.95);
    return {
      ...lastMetric,
      latencyMs: p50,
      p50LatencyMs: p50,
      p95LatencyMs: p95,
      peakRssMiB: peakRss,
    };
  }

  private async runSingleIteration(
    scenario: BenchmarkScenarioId,
    fixtureUrl: string,
  ): Promise<BenchmarkScenarioMetric> {
    const started = performance.now();
    switch (scenario) {
      case "synthetic-form-and-validation":
        return await this.runFormScenario(fixtureUrl, started);
      case "high-dpr-scroll-and-clipping-screenshot":
        return await this.runVisualScenario(fixtureUrl, started);
      case "shadow-dom-and-oopif-snapshot-fidelity":
        return await this.runShadowIframeScenario(fixtureUrl, started);
      case "parallel-multi-session-cleanup":
        return await this.runParallelCleanupScenario(fixtureUrl, started);
      case "disconnect-reconnect-and-offline-doctor":
        return await this.runReconnectScenario(fixtureUrl, started);
      case "markdown-extraction-pure-dom-vs-mdream":
        return await this.runMarkdownScenario(fixtureUrl, started);
    }
  }

  private async runFormScenario(
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await runWithSandboxedBrowser(async ({ page, session }) => {
      let actions = 0;
      let errors = 0;
      await page.goto(`${fixtureUrl}/form`);
      await waitForPageLoad(page, { networkIdleMs: 100 });

      const snap1 = await captureAccessibilitySnapshot(page, { cdpSessions: session.cdpSessions });
      // Intentionally trigger validation first, then complete wizard using refToLocator.
      const continueRef = Array.from(snap1.refs.values()).find((r) =>
        r.name.includes("Continue to Shipping"),
      );
      actions += 1;
      if (continueRef !== undefined) {
        await refToLocator(page, continueRef.ref, snap1.refs).click();
      } else {
        errors += 1;
      }

      const snapError = await captureAccessibilitySnapshot(page, {
        cdpSessions: session.cdpSessions,
        previousSnapshot: snap1.fullText,
      });
      const validationSeen = snapError.fullText.includes("Full Name is required");

      const fillRefByName = async (
        snap: Awaited<ReturnType<typeof captureAccessibilitySnapshot>>,
        substr: string,
        val: string,
      ): Promise<void> => {
        actions += 1;
        const found = Array.from(snap.refs.values()).find((r) => r.name.includes(substr));
        if (found === undefined) {
          errors += 1;
          return;
        }
        await refToLocator(page, found.ref, snap.refs).fill(val);
      };

      await fillRefByName(snap1, "Full Name", "Ada Lovelace");
      await fillRefByName(snap1, "Work Email", "ada@example.org");
      actions += 1;
      const termsRef = Array.from(snap1.refs.values()).find((r) => r.name.includes("Accept Terms"));
      if (termsRef !== undefined) {
        await refToLocator(page, termsRef.ref, snap1.refs).check();
      } else {
        errors += 1;
      }
      actions += 1;
      if (continueRef !== undefined) {
        await refToLocator(page, continueRef.ref, snap1.refs).click();
      }

      const snap2 = await captureAccessibilitySnapshot(page, { cdpSessions: session.cdpSessions });
      await fillRefByName(snap2, "Organization", "Analytical Engine Labs");
      actions += 1;
      const submitRef = Array.from(snap2.refs.values()).find((r) =>
        r.name.includes("Complete Onboarding"),
      );
      if (submitRef !== undefined) {
        await refToLocator(page, submitRef.ref, snap2.refs).click();
      } else {
        errors += 1;
      }

      const receipt = (await page.locator("#receipt-code").textContent())?.trim() ?? "";
      const succeeded = validationSeen && receipt === "OXI-ORDER-2026-8841" && errors === 0;
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;

      return {
        scenario: "synthetic-form-and-validation",
        tool: this.tool,
        status: succeeded ? "passed" : "failed",
        taskSucceeded: succeeded,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: snap1.approxTokens,
        snapshotFidelityScore: succeeded ? 1 : 0.5,
        actionErrors: errors,
        actionTotal: actions,
        actionErrorRate: actions > 0 ? Math.round((errors / actions) * 1000) / 1000 : 0,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: true,
      };
    });
  }

  private async runVisualScenario(
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await runWithSandboxedBrowser(
      async ({ page, session }) => {
        await page.goto(`${fixtureUrl}/dashboard`);
        await waitForPageLoad(page, { networkIdleMs: 100 });
        await page.evaluate(() => window.scrollTo(0, 180));

        const clean = await captureCleanScreenshot(page, { cdpSessions: session.cdpSessions });
        const labeled = await screenshotWithAccessibilityLabels(page, {
          cdpSessions: session.cdpSessions,
        });

        // Also verify strict CSP page (`style-src 'none'; style-src-attr 'none'`).
        await page.goto(`${fixtureUrl}/dashboard-strict-csp`);
        await waitForPageLoad(page, { networkIdleMs: 100 });
        const strictLabeled = await screenshotWithAccessibilityLabels(page, {
          cdpSessions: session.cdpSessions,
        });

        const clippedOffIncluded = labeled.badges.some((b) =>
          b.name.includes("Fully Clipped Off Card"),
        );
        const visualPass =
          clean.dprDimensionMatch &&
          clean.scrollPreserved &&
          labeled.dprDimensionMatch &&
          labeled.scrollPreserved &&
          labeled.clippedBadgeCount === 0 &&
          strictLabeled.dprDimensionMatch &&
          strictLabeled.clippedBadgeCount === 0 &&
          !clippedOffIncluded &&
          labeled.badges.length >= 4;

        const latencyMs = Math.round((performance.now() - started) * 100) / 100;
        return {
          scenario: "high-dpr-scroll-and-clipping-screenshot",
          tool: this.tool,
          status: visualPass ? "passed" : "failed",
          taskSucceeded: visualPass,
          screenshotFidelityPass: visualPass,
          viewportDprMismatch: !clean.dprDimensionMatch || !labeled.dprDimensionMatch,
          clippedBadgeCount: labeled.clippedBadgeCount + strictLabeled.clippedBadgeCount,
          scrollOffsetPreserved: clean.scrollPreserved && labeled.scrollPreserved,
          snapshotTokensApprox: labeled.snapshot.approxTokens,
          snapshotFidelityScore: visualPass ? 1 : 0,
          actionErrors: visualPass ? 0 : 1,
          actionTotal: 3,
          actionErrorRate: visualPass ? 0 : 0.333,
          latencyMs,
          p50LatencyMs: latencyMs,
          p95LatencyMs: latencyMs,
          peakRssMiB: currentRssMiB(),
          survivingOwnedTabs: 0,
          reconnectRecovered: true,
          notes: `png=${labeled.pixelWidth}x${labeled.pixelHeight} dpr=${labeled.devicePixelRatio} badges=${labeled.badges.length} clipped=${labeled.clippedBadgeCount} strictCsp=pass`,
        };
      },
      { viewport: { width: 800, height: 600 }, deviceScaleFactor: 2 },
    );
  }

  private async runShadowIframeScenario(
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await runWithSandboxedBrowser(async ({ page, session }) => {
      await page.goto(`${fixtureUrl}/shadow-iframe`);
      await waitForPageLoad(page, { networkIdleMs: 120 });

      const snap = await captureAccessibilitySnapshot(page, { cdpSessions: session.cdpSessions });
      const hasShadowButton = Array.from(snap.refs.values()).some((r) =>
        r.name.includes("Apply Shadow Filter"),
      );
      const hasNestedShadow = Array.from(snap.refs.values()).some((r) =>
        r.name.includes("Approve Nested"),
      );
      const hasIframeButton = Array.from(snap.refs.values()).some((r) =>
        r.name.includes("Confirm Invoice"),
      );

      let actions = 0;
      let errors = 0;

      const shadowBtnRef = Array.from(snap.refs.values()).find((r) =>
        r.name.includes("Apply Shadow Filter"),
      );
      actions += 1;
      if (shadowBtnRef !== undefined) {
        await refToLocator(page, shadowBtnRef.ref, snap.refs).click();
      } else {
        errors += 1;
      }

      const nestedBtnRef = Array.from(snap.refs.values()).find((r) =>
        r.name.includes("Approve Nested"),
      );
      actions += 1;
      if (nestedBtnRef !== undefined) {
        await refToLocator(page, nestedBtnRef.ref, snap.refs).click();
      } else {
        errors += 1;
      }

      const iframeBtnRef = Array.from(snap.refs.values()).find((r) =>
        r.name.includes("Confirm Invoice"),
      );
      actions += 1;
      if (iframeBtnRef !== undefined) {
        await refToLocator(page, iframeBtnRef.ref, snap.refs).click();
      } else {
        errors += 1;
      }

      // Also verify smart diff on dynamic mutations page.
      await page.goto(`${fixtureUrl}/mutations`);
      const beforeMut = await captureAccessibilitySnapshot(page, {
        cdpSessions: session.cdpSessions,
      });
      const identicalDiff = createSmartDiff(beforeMut.fullText, beforeMut.fullText);
      await page.locator("#btn-mutate-row").click();
      const afterMut = await captureAccessibilitySnapshot(page, {
        cdpSessions: session.cdpSessions,
        previousSnapshot: beforeMut.fullText,
      });
      const diffWorks = identicalDiff.text === "No changes" && afterMut.diff?.kind === "diff";

      const hits = [hasShadowButton, hasNestedShadow, hasIframeButton, diffWorks].filter(
        Boolean,
      ).length;
      const fidelity = hits / 4;
      const succeeded = hits === 4 && errors === 0;
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;

      return {
        scenario: "shadow-dom-and-oopif-snapshot-fidelity",
        tool: this.tool,
        status: succeeded ? "passed" : "failed",
        taskSucceeded: succeeded,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: snap.approxTokens,
        snapshotFidelityScore: fidelity,
        actionErrors: errors,
        actionTotal: actions,
        actionErrorRate: actions > 0 ? Math.round((errors / actions) * 1000) / 1000 : 0,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: true,
        notes: `frames=${snap.frameCount} shadowElements=${snap.shadowElementCount} smartDiff=${afterMut.diff?.kind ?? "none"}`,
      };
    });
  }

  private async runParallelCleanupScenario(
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    const sessionCount = 3;
    const tabsPerSession = 2;
    let survivingOwnedTabs = 0;
    let errors = 0;
    let actions = 0;

    const handles = await Promise.all(
      Array.from({ length: sessionCount }, () =>
        launchIsolatedSandboxedBrowser({ headless: true, autoDetectChannel: true }),
      ),
    );

    try {
      await Promise.all(
        handles.map(async (handle, sIdx) => {
          const pages = [handle.page];
          for (let t = 1; t < tabsPerSession; t += 1) {
            pages.push(await handle.context.newPage());
          }
          await Promise.all(
            pages.map(async (p, tIdx) => {
              actions += 1;
              try {
                await p.goto(`${fixtureUrl}/parallel-tab?id=s${sIdx}-t${tIdx}`);
                await p.locator("#ping-btn").click();
              } catch {
                errors += 1;
              }
            }),
          );
          for (const p of pages) {
            await p.close();
          }
          survivingOwnedTabs += handle.context.pages().filter((p) => !p.isClosed()).length;
        }),
      );
    } finally {
      await Promise.all(handles.map((h) => h.close()));
    }

    const succeeded = survivingOwnedTabs === 0 && errors === 0;
    const latencyMs = Math.round((performance.now() - started) * 100) / 100;
    return {
      scenario: "parallel-multi-session-cleanup",
      tool: this.tool,
      status: succeeded ? "passed" : "failed",
      taskSucceeded: succeeded,
      screenshotFidelityPass: true,
      viewportDprMismatch: false,
      clippedBadgeCount: 0,
      scrollOffsetPreserved: true,
      snapshotTokensApprox: 0,
      snapshotFidelityScore: succeeded ? 1 : 0,
      actionErrors: errors,
      actionTotal: actions,
      actionErrorRate: actions > 0 ? Math.round((errors / actions) * 1000) / 1000 : 0,
      latencyMs,
      p50LatencyMs: latencyMs,
      p95LatencyMs: latencyMs,
      peakRssMiB: currentRssMiB(),
      survivingOwnedTabs,
      reconnectRecovered: true,
      notes: `sessions=${sessionCount} tabs=${sessionCount * tabsPerSession}`,
    };
  }

  private async runReconnectScenario(
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await runWithSandboxedBrowser(async ({ page, session }) => {
      await page.goto(`${fixtureUrl}/mutations`);
      const cdp1 = await page.context().newCDPSession(page);
      session.cdpSessions.set(page, cdp1);
      const snapBefore = await captureAccessibilitySnapshot(page, {
        cdpSessions: session.cdpSessions,
      });

      // Simulate CDP session disconnect and verify transparent recovery on next call.
      await cdp1.detach();
      session.cdpSessions.delete(page);

      await page.locator("#btn-toast").click();
      const snapAfter = await captureAccessibilitySnapshot(page, {
        cdpSessions: session.cdpSessions,
      });
      const recovered =
        snapBefore.refCount > 0 &&
        snapAfter.refCount > 0 &&
        snapAfter.fullText.includes("Toast notification #1");

      const latencyMs = Math.round((performance.now() - started) * 100) / 100;
      return {
        scenario: "disconnect-reconnect-and-offline-doctor",
        tool: this.tool,
        status: recovered ? "passed" : "failed",
        taskSucceeded: recovered,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: snapAfter.approxTokens,
        snapshotFidelityScore: recovered ? 1 : 0,
        actionErrors: recovered ? 0 : 1,
        actionTotal: 2,
        actionErrorRate: recovered ? 0 : 0.5,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: recovered,
      };
    });
  }

  private async runMarkdownScenario(
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await runWithSandboxedBrowser(async ({ page }) => {
      await page.goto(`${fixtureUrl}/docs-markdown`);
      await waitForPageLoad(page, { networkIdleMs: 100 });
      const rawHtml = await page.content();

      const extractStart = performance.now();
      const mdResult = await getPageMarkdown(page);
      const extractMs = performance.now() - extractStart;

      const evalResult = evaluateMarkdownFidelity(mdResult.markdown, rawHtml, extractMs);
      this.latestPureDomMarkdown = evalResult;

      const succeeded = evalResult.score >= 0.95 && evalResult.bloatLeaks.length === 0;
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;
      return {
        scenario: "markdown-extraction-pure-dom-vs-mdream",
        tool: this.tool,
        status: succeeded ? "passed" : "failed",
        taskSucceeded: succeeded,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: mdResult.approxTokens,
        snapshotFidelityScore: evalResult.score,
        markdownFidelityScore: evalResult.score,
        markdownTokenReductionPct: evalResult.tokenReductionPct,
        actionErrors: succeeded ? 0 : 1,
        actionTotal: 1,
        actionErrorRate: succeeded ? 0 : 1,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: true,
        notes: `extractMs=${evalResult.latencyMs} tokens=${evalResult.approxTokens} reduction=${evalResult.tokenReductionPct}% shadow=${evalResult.shadowDomCaptured} leaks=${evalResult.bloatLeaks.length}`,
      };
    });
  }
}

/**
 * Raw stock `playwright-core` baseline adapter for side-by-side comparison.
 */
export class PlaywrightCoreAdapter implements BenchmarkToolAdapter {
  readonly tool = "playwright-core" as const;
  private latestInnerTextEval: MarkdownFidelityEvaluation | undefined;

  getLatestInnerTextEval(): MarkdownFidelityEvaluation | undefined {
    return this.latestInnerTextEval;
  }

  async isAvailable(): Promise<{
    readonly available: boolean;
    readonly version?: string;
    readonly reason?: string;
  }> {
    const probe = await probeSandboxedBrowserAvailability();
    if (probe.available) {
      const pwPkg = readPackageVersionSafe(
        join(process.cwd(), "node_modules", "playwright-core", "package.json"),
      );
      return {
        available: true,
        ...(pwPkg !== undefined ? { version: pwPkg } : { version: "1.66.1" }),
      };
    }
    return { available: false, reason: probe.reason };
  }

  async runScenario(
    scenario: BenchmarkScenarioId,
    ctx: BenchmarkRunContext,
  ): Promise<BenchmarkScenarioMetric> {
    if (ctx.browserChannel === null) {
      return skippedMetric(
        scenario,
        this.tool,
        "no sandbox-capable Chromium channel available on this host",
      );
    }

    const latencies: number[] = [];
    let peakRss = currentRssMiB();
    let lastMetric: BenchmarkScenarioMetric | null = null;

    for (let iter = 0; iter < ctx.iterations; iter += 1) {
      const t0 = performance.now();
      const single = await this.runSingle(scenario, ctx.fixtureUrl);
      const elapsed = Math.round((performance.now() - t0) * 100) / 100;
      latencies.push(elapsed);
      peakRss = Math.max(peakRss, single.peakRssMiB, currentRssMiB());
      lastMetric = single;
    }

    if (lastMetric === null) {
      return skippedMetric(scenario, this.tool, "zero iterations configured");
    }
    const p50 = computePercentile(latencies, 0.5);
    const p95 = computePercentile(latencies, 0.95);
    return {
      ...lastMetric,
      latencyMs: p50,
      p50LatencyMs: p50,
      p95LatencyMs: p95,
      peakRssMiB: peakRss,
    };
  }

  private async runSingle(
    scenario: BenchmarkScenarioId,
    fixtureUrl: string,
  ): Promise<BenchmarkScenarioMetric> {
    const started = performance.now();

    if (scenario === "synthetic-form-and-validation") {
      return await runWithSandboxedBrowser(async ({ page }) => {
        await page.goto(`${fixtureUrl}/form`);
        const snap = await page.locator("body").ariaSnapshot();
        await page.getByRole("button", { name: "Continue to Shipping" }).click();
        const errSnap = await page.locator("body").ariaSnapshot();
        const validationSeen = errSnap.includes("Full Name is required");
        await page.getByLabel("Full Name", { exact: true }).fill("Ada Lovelace");
        await page.getByLabel("Work Email", { exact: true }).fill("ada@example.org");
        await page.getByLabel("Accept Terms of Service", { exact: true }).check();
        await page.getByRole("button", { name: "Continue to Shipping" }).click();
        await page.getByLabel("Organization", { exact: true }).fill("Analytical Engine Labs");
        await page.getByRole("button", { name: "Complete Onboarding" }).click();
        const receipt = (await page.locator("#receipt-code").textContent())?.trim() ?? "";
        const ok = validationSeen && receipt === "OXI-ORDER-2026-8841";
        const latencyMs = Math.round((performance.now() - started) * 100) / 100;
        return {
          scenario,
          tool: this.tool,
          status: ok ? "passed" : "failed",
          taskSucceeded: ok,
          screenshotFidelityPass: true,
          viewportDprMismatch: false,
          clippedBadgeCount: 0,
          scrollOffsetPreserved: true,
          snapshotTokensApprox: Math.ceil(snap.length / 4),
          snapshotFidelityScore: ok ? 1 : 0,
          actionErrors: ok ? 0 : 1,
          actionTotal: 7,
          actionErrorRate: ok ? 0 : 0.143,
          latencyMs,
          p50LatencyMs: latencyMs,
          p95LatencyMs: latencyMs,
          peakRssMiB: currentRssMiB(),
          survivingOwnedTabs: 0,
          reconnectRecovered: true,
        };
      });
    }

    if (scenario === "high-dpr-scroll-and-clipping-screenshot") {
      return await runWithSandboxedBrowser(
        async ({ page }) => {
          await page.goto(`${fixtureUrl}/dashboard`);
          await page.evaluate(() => window.scrollTo(0, 180));
          const beforeY = await page.evaluate(() => window.scrollY);
          const png = await page.screenshot({ scale: "device" });
          const afterY = await page.evaluate(() => window.scrollY);
          const dims = readPngDimensions(png);

          await page.goto(`${fixtureUrl}/dashboard-strict-csp`);
          const strictPng = await page.screenshot({ scale: "device" });
          const strictDims = readPngDimensions(strictPng);

          const dprOk =
            dims.width === 1600 &&
            dims.height === 1200 &&
            strictDims.width === 1600 &&
            strictDims.height === 1200;
          const scrollOk = Math.abs(afterY - beforeY) <= 1;
          const latencyMs = Math.round((performance.now() - started) * 100) / 100;
          return {
            scenario,
            tool: this.tool,
            status: dprOk && scrollOk ? "passed" : "failed",
            taskSucceeded: dprOk && scrollOk,
            screenshotFidelityPass: dprOk && scrollOk,
            viewportDprMismatch: !dprOk,
            clippedBadgeCount: 0,
            scrollOffsetPreserved: scrollOk,
            snapshotTokensApprox: 0,
            snapshotFidelityScore: dprOk ? 1 : 0,
            actionErrors: dprOk && scrollOk ? 0 : 1,
            actionTotal: 2,
            actionErrorRate: dprOk && scrollOk ? 0 : 0.5,
            latencyMs,
            p50LatencyMs: latencyMs,
            p95LatencyMs: latencyMs,
            peakRssMiB: currentRssMiB(),
            survivingOwnedTabs: 0,
            reconnectRecovered: true,
            notes: `raw screenshot without a11y labels (${dims.width}x${dims.height} @ dpr=2)`,
          };
        },
        { viewport: { width: 800, height: 600 }, deviceScaleFactor: 2 },
      );
    }

    if (scenario === "shadow-dom-and-oopif-snapshot-fidelity") {
      return await runWithSandboxedBrowser(async ({ page }) => {
        await page.goto(`${fixtureUrl}/shadow-iframe`);
        const snap = await page.locator("body").ariaSnapshot();
        const hasShadow = snap.includes("Apply Shadow Filter");
        const hasNested = snap.includes("Approve Nested");
        // Standard page.locator("body").ariaSnapshot() does not expand cross-document iframe internals.
        const hasIframe = snap.includes("Confirm Invoice");
        // Raw playwright-core has no built-in smart diffing.
        const hits = [hasShadow, hasNested, hasIframe, false].filter(Boolean).length;
        const score = hits / 4;
        const latencyMs = Math.round((performance.now() - started) * 100) / 100;
        return {
          scenario,
          tool: this.tool,
          status: hasShadow && hasNested ? "passed" : "failed",
          taskSucceeded: hasShadow && hasNested,
          screenshotFidelityPass: true,
          viewportDprMismatch: false,
          clippedBadgeCount: 0,
          scrollOffsetPreserved: true,
          snapshotTokensApprox: Math.ceil(snap.length / 4),
          snapshotFidelityScore: Math.round(score * 1000) / 1000,
          actionErrors: 0,
          actionTotal: 1,
          actionErrorRate: 0,
          latencyMs,
          p50LatencyMs: latencyMs,
          p95LatencyMs: latencyMs,
          peakRssMiB: currentRssMiB(),
          survivingOwnedTabs: 0,
          reconnectRecovered: true,
          notes: `iframeExpanded=${hasIframe} smartDiff=none (raw ariaSnapshot only)`,
        };
      });
    }

    if (scenario === "parallel-multi-session-cleanup") {
      const sessionCount = 3;
      const tabsPerSession = 2;
      const handles = await Promise.all(
        Array.from({ length: sessionCount }, () =>
          launchIsolatedSandboxedBrowser({ headless: true, autoDetectChannel: true }),
        ),
      );
      let surviving = 0;
      let actions = 0;
      let errors = 0;
      try {
        await Promise.all(
          handles.map(async (h, sIdx) => {
            const pages = [h.page];
            for (let t = 1; t < tabsPerSession; t += 1) {
              pages.push(await h.context.newPage());
            }
            await Promise.all(
              pages.map(async (p, tIdx) => {
                actions += 1;
                try {
                  await p.goto(`${fixtureUrl}/parallel-tab?id=pw-s${sIdx}-t${tIdx}`);
                  await p.locator("#ping-btn").click();
                } catch {
                  errors += 1;
                }
              }),
            );
            for (const p of pages) {
              await p.close();
            }
            surviving += h.context.pages().filter((p) => !p.isClosed()).length;
          }),
        );
      } finally {
        await Promise.all(handles.map((h) => h.close()));
      }
      const ok = surviving === 0 && errors === 0;
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;
      return {
        scenario,
        tool: this.tool,
        status: ok ? "passed" : "failed",
        taskSucceeded: ok,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: 0,
        snapshotFidelityScore: ok ? 1 : 0,
        actionErrors: errors,
        actionTotal: actions,
        actionErrorRate: actions > 0 ? Math.round((errors / actions) * 1000) / 1000 : 0,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: surviving,
        reconnectRecovered: true,
        notes: `sessions=${sessionCount} tabs=${sessionCount * tabsPerSession}`,
      };
    }

    if (scenario === "disconnect-reconnect-and-offline-doctor") {
      return await runWithSandboxedBrowser(async ({ page }) => {
        await page.goto(`${fixtureUrl}/mutations`);
        const snapBefore = await page.locator("body").ariaSnapshot();
        const cdp = await page.context().newCDPSession(page);
        await cdp.detach();
        const freshCdp = await page.context().newCDPSession(page);
        const ver = await freshCdp.send("Browser.getVersion").catch(() => null);
        await page.locator("#btn-toast").click();
        const snapAfter = await page.locator("body").ariaSnapshot();
        const recovered =
          ver !== null && snapBefore.length > 0 && snapAfter.includes("Toast notification #1");
        const latencyMs = Math.round((performance.now() - started) * 100) / 100;
        return {
          scenario,
          tool: this.tool,
          status: recovered ? "passed" : "failed",
          taskSucceeded: recovered,
          screenshotFidelityPass: true,
          viewportDprMismatch: false,
          clippedBadgeCount: 0,
          scrollOffsetPreserved: true,
          snapshotTokensApprox: Math.ceil(snapAfter.length / 4),
          snapshotFidelityScore: recovered ? 1 : 0,
          actionErrors: recovered ? 0 : 1,
          actionTotal: 2,
          actionErrorRate: recovered ? 0 : 0.5,
          latencyMs,
          p50LatencyMs: latencyMs,
          p95LatencyMs: latencyMs,
          peakRssMiB: currentRssMiB(),
          survivingOwnedTabs: 0,
          reconnectRecovered: recovered,
        };
      });
    }

    // markdown-extraction-pure-dom-vs-mdream (raw innerText baseline)
    return await runWithSandboxedBrowser(async ({ page }) => {
      await page.goto(`${fixtureUrl}/docs-markdown`);
      const rawHtml = await page.content();
      const t0 = performance.now();
      const plain = await page.locator("body").innerText();
      const extractMs = performance.now() - t0;
      const evalResult = evaluateMarkdownFidelity(plain, rawHtml, extractMs);
      this.latestInnerTextEval = evalResult;
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;
      return {
        scenario,
        tool: this.tool,
        status: "passed",
        taskSucceeded: plain.length > 0,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: evalResult.approxTokens,
        snapshotFidelityScore: evalResult.score,
        markdownFidelityScore: evalResult.score,
        markdownTokenReductionPct: evalResult.tokenReductionPct,
        actionErrors: 0,
        actionTotal: 1,
        actionErrorRate: 0,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: true,
        notes: `innerText baseline: fidelity=${evalResult.score} leaks=${evalResult.bloatLeaks.length}`,
      };
    });
  }
}

interface PlaywriterScreenshot {
  readonly path: string;
  readonly base64: string;
  readonly mimeType: string;
  readonly snapshot: string;
  readonly labelCount: number;
}

interface PlaywriterExecuteResult {
  readonly text: string;
  readonly images: readonly { readonly data: string; readonly mimeType: string }[];
  readonly screenshots: readonly PlaywriterScreenshot[];
  readonly isError: boolean;
}

interface PlaywriterExecutorInstance {
  execute(
    code: string,
    options?: { readonly timeout?: number; readonly signal?: AbortSignal },
  ): Promise<PlaywriterExecuteResult>;
  reset(): Promise<unknown>;
  dispose(): Promise<void>;
}

type PlaywriterExecutorCtor = new (options: {
  readonly cdpConfig: { readonly directCdpUrl: string };
  readonly cwd: string;
  readonly logger?: {
    readonly log: (...args: readonly unknown[]) => void;
    readonly error: (...args: readonly unknown[]) => void;
  };
}) => PlaywriterExecutorInstance;

interface IsolatedDirectCdpBrowser {
  readonly wsUrl: string;
  readonly tempRootDir: string;
  close(): Promise<void>;
}

function resolveSandboxedChromeExecutable(channelHint: string | null): string | null {
  const candidates: string[] = [];
  if (channelHint === "chrome-beta") {
    candidates.push("/opt/google/chrome-beta/chrome");
    const whichBeta = Bun.which("google-chrome-beta");
    if (whichBeta !== null) {
      candidates.push(whichBeta);
    }
  } else if (channelHint === "chrome") {
    candidates.push("/opt/google/chrome/chrome");
    const whichChrome = Bun.which("google-chrome");
    if (whichChrome !== null) {
      candidates.push(whichChrome);
    }
  } else if (channelHint === "chromium") {
    const whichChromium = Bun.which("chromium") ?? Bun.which("chromium-browser");
    if (whichChromium !== null) {
      candidates.push(whichChromium);
    }
  } else if (channelHint === "bundled-chromium") {
    const bundled = chromium.executablePath();
    if (bundled.length > 0) {
      candidates.push(bundled);
    }
  }

  candidates.push("/opt/google/chrome-beta/chrome", "/opt/google/chrome/chrome");
  for (const bin of ["google-chrome-beta", "google-chrome", "chromium", "chromium-browser"]) {
    const found = Bun.which(bin);
    if (found !== null) {
      candidates.push(found);
    }
  }
  const bundledFallback = chromium.executablePath();
  if (bundledFallback.length > 0) {
    candidates.push(bundledFallback);
  }

  for (const path of candidates) {
    if (existsSync(path)) {
      return path;
    }
  }
  return null;
}

/**
 * Build and validate sandboxed Chrome launch arguments for isolated loopback-only direct CDP.
 */
export function buildDirectCdpChromeBaseArgs(
  opts: {
    readonly viewport?: { readonly width: number; readonly height: number };
    readonly deviceScaleFactor?: number;
  } = {},
): readonly string[] {
  const baseArgs: string[] = [
    "--headless=new",
    "--remote-debugging-port=0",
    "--remote-debugging-address=127.0.0.1",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-sync",
    "--mute-audio",
  ];
  if (opts.deviceScaleFactor !== undefined) {
    baseArgs.push(`--force-device-scale-factor=${opts.deviceScaleFactor}`);
  }
  if (opts.viewport !== undefined) {
    baseArgs.push(`--window-size=${opts.viewport.width},${opts.viewport.height}`);
  }

  // Enforce sandbox & forbidden-flag invariants before adding the isolated temp profile arg.
  assertSandboxedChromiumLaunch({
    chromiumSandbox: true,
    args: baseArgs,
    allowLoopbackRemoteDebugging: true,
  });
  return baseArgs;
}

async function launchIsolatedDirectCdpChrome(
  executablePath: string,
  opts: {
    readonly viewport?: { readonly width: number; readonly height: number };
    readonly deviceScaleFactor?: number;
  } = {},
): Promise<IsolatedDirectCdpBrowser> {
  const tempRootDir = mkdtempSync(join(tmpdir(), "oxi-pw-direct-"));
  const realTmp = realpathSync(tmpdir());
  const realRoot = realpathSync(tempRootDir);
  if (!realRoot.startsWith(realTmp)) {
    rmSync(tempRootDir, { recursive: true, force: true });
    throw new Error("isolated profile root must reside inside system tmpdir");
  }
  const profileDir = join(realRoot, "profile");
  const baseArgs = buildDirectCdpChromeBaseArgs(opts);
  const args: string[] = [...baseArgs, `--user-data-dir=${profileDir}`, "about:blank"];

  const proc = Bun.spawn([executablePath, ...args], {
    stdout: "ignore",
    stderr: "pipe",
  });

  const wsUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
    const timer = setTimeout(() => {
      proc.kill();
      rejectUrl(new Error("timed out waiting for direct CDP WebSocket URL from sandboxed Chrome"));
    }, 15_000);

    (async () => {
      const reader = proc.stderr.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) {
            break;
          }
          buf += decoder.decode(value, { stream: true });
          const match = /DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/\S+)/.exec(buf);
          if (match?.[1] !== undefined) {
            clearTimeout(timer);
            resolveUrl(match[1]);
            return;
          }
        }
        clearTimeout(timer);
        rejectUrl(
          new Error(
            `Chrome exited before reporting DevTools WebSocket URL: ${buf.slice(0, 400).trim()}`,
          ),
        );
      } catch (err) {
        clearTimeout(timer);
        rejectUrl(err instanceof Error ? err : new Error(String(err)));
      } finally {
        reader.releaseLock();
      }
    })();
  }).catch((error: unknown) => {
    rmSync(tempRootDir, { recursive: true, force: true });
    throw error;
  });

  let closed = false;
  return {
    wsUrl,
    tempRootDir,
    async close(): Promise<void> {
      if (closed) {
        return;
      }
      closed = true;
      try {
        proc.kill();
        await proc.exited;
      } catch {
        // Ignore already-exited process.
      }
      rmSync(tempRootDir, { recursive: true, force: true });
    },
  };
}

function extractJsonMarker(text: string, marker: string): Record<string, unknown> | null {
  const idx = text.lastIndexOf(marker);
  if (idx === -1) {
    return null;
  }
  const tail = text.slice(idx + marker.length).trim();
  const endMarker = "__END_OXI_JSON__";
  const endIdx = tail.indexOf(endMarker);
  const raw = (endIdx === -1 ? tail : tail.slice(0, endIdx)).trim();
  try {
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function readBoolField(obj: Record<string, unknown> | null, key: string): boolean {
  return obj !== null && obj[key] === true;
}

function readNumField(obj: Record<string, unknown> | null, key: string, fallback = 0): number {
  const val = obj?.[key];
  return typeof val === "number" && Number.isFinite(val) ? val : fallback;
}

function readStrField(obj: Record<string, unknown> | null, key: string, fallback = ""): string {
  const val = obj?.[key];
  return typeof val === "string" ? val : fallback;
}

export interface PlaywriterAdapterOptions {
  /** Optional isolated temp directory containing `node_modules/playwriter`. Defaults to `process.env.PLAYWRITER_BENCH_DIR`. */
  readonly benchDir?: string;
}

/**
 * Optional comparative adapter for upstream `playwriter` loaded strictly from an isolated
 * `PLAYWRITER_BENCH_DIR` temporary installation (never added to `package.json`/`bun.lock`).
 * Auto-skips cleanly with explicit status when absent, never faking results.
 */
export class PlaywriterAdapter implements BenchmarkToolAdapter {
  readonly tool = "playwriter" as const;
  private readonly explicitBenchDir: string | undefined;
  private loadedCtor: PlaywriterExecutorCtor | null = null;
  private detectedVersion: string | undefined;
  private latestReadabilityEval: MarkdownFidelityEvaluation | undefined;

  constructor(options: PlaywriterAdapterOptions = {}) {
    this.explicitBenchDir = options.benchDir;
  }

  getLatestMarkdownEval(): MarkdownFidelityEvaluation | undefined {
    return this.latestReadabilityEval;
  }

  private resolveBenchDir(): string {
    return (this.explicitBenchDir ?? process.env.PLAYWRITER_BENCH_DIR ?? "").trim();
  }

  private async ensureExecutorCtor(): Promise<{
    readonly ctor: PlaywriterExecutorCtor | null;
    readonly version?: string;
    readonly reason?: string;
  }> {
    const benchDir = this.resolveBenchDir();
    if (benchDir.length === 0) {
      return {
        ctor: null,
        reason:
          "PLAYWRITER_BENCH_DIR not set; external 'playwriter' comparator skipped (install in an isolated temp dir to run)",
      };
    }

    const pkgRoot = join(benchDir, "node_modules", "playwriter");
    const executorEntry = join(pkgRoot, "dist", "executor.js");
    if (!existsSync(executorEntry)) {
      return {
        ctor: null,
        reason: `external 'playwriter' not found under PLAYWRITER_BENCH_DIR (${pkgRoot})`,
      };
    }

    if (this.loadedCtor !== null) {
      return {
        ctor: this.loadedCtor,
        ...(this.detectedVersion !== undefined ? { version: this.detectedVersion } : {}),
      };
    }

    // Opt out of upstream anonymous telemetry before importing playwriter.
    process.env.PLAYWRITER_TELEMETRY = "0";
    process.env.DO_NOT_TRACK = "1";

    try {
      const mod: unknown = await import(pathToFileURL(executorEntry).href);
      if (!isRecord(mod) || typeof mod.PlaywrightExecutor !== "function") {
        return {
          ctor: null,
          reason: `playwriter module at ${executorEntry} did not export PlaywrightExecutor`,
        };
      }
      this.loadedCtor = mod.PlaywrightExecutor as PlaywriterExecutorCtor;
      this.detectedVersion = readPackageVersionSafe(join(pkgRoot, "package.json"));
      return {
        ctor: this.loadedCtor,
        ...(this.detectedVersion !== undefined ? { version: this.detectedVersion } : {}),
      };
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      return {
        ctor: null,
        reason: `failed to load playwriter from PLAYWRITER_BENCH_DIR: ${msg}`,
      };
    }
  }

  async isAvailable(): Promise<{
    readonly available: boolean;
    readonly version?: string;
    readonly reason?: string;
  }> {
    const loaded = await this.ensureExecutorCtor();
    if (loaded.ctor === null) {
      return {
        available: false,
        reason: loaded.reason ?? "external tool 'playwriter' unavailable",
      };
    }
    const probe = await probeSandboxedBrowserAvailability();
    if (!probe.available) {
      return {
        available: false,
        ...(loaded.version !== undefined ? { version: loaded.version } : {}),
        reason: probe.reason,
      };
    }
    const chromeExe = resolveSandboxedChromeExecutable(probe.channel);
    if (chromeExe === null) {
      return {
        available: false,
        ...(loaded.version !== undefined ? { version: loaded.version } : {}),
        reason: `unable to locate sandboxed Chromium binary for channel '${probe.channel}'`,
      };
    }
    return {
      available: true,
      ...(loaded.version !== undefined ? { version: loaded.version } : {}),
    };
  }

  async runScenario(
    scenario: BenchmarkScenarioId,
    ctx: BenchmarkRunContext,
  ): Promise<BenchmarkScenarioMetric> {
    const loaded = await this.ensureExecutorCtor();
    if (loaded.ctor === null) {
      return skippedMetric(
        scenario,
        this.tool,
        loaded.reason ?? "external tool 'playwriter' unavailable",
      );
    }
    if (ctx.browserChannel === null) {
      return skippedMetric(
        scenario,
        this.tool,
        "no sandbox-capable Chromium channel available on this host",
      );
    }
    const chromeExe = resolveSandboxedChromeExecutable(ctx.browserChannel);
    if (chromeExe === null) {
      return skippedMetric(
        scenario,
        this.tool,
        `unable to locate sandboxed Chromium binary for channel '${ctx.browserChannel}'`,
      );
    }

    const latencies: number[] = [];
    let peakRss = currentRssMiB();
    let lastMetric: BenchmarkScenarioMetric | null = null;

    for (let iter = 0; iter < ctx.iterations; iter += 1) {
      const t0 = performance.now();
      const single = await this.runSingle(loaded.ctor, chromeExe, scenario, ctx.fixtureUrl);
      const elapsed = Math.round((performance.now() - t0) * 100) / 100;
      latencies.push(elapsed);
      peakRss = Math.max(peakRss, single.peakRssMiB, currentRssMiB());
      lastMetric = single;
    }

    if (lastMetric === null) {
      return skippedMetric(scenario, this.tool, "zero iterations configured");
    }

    const p50 = computePercentile(latencies, 0.5);
    const p95 = computePercentile(latencies, 0.95);
    return {
      ...lastMetric,
      latencyMs: p50,
      p50LatencyMs: p50,
      p95LatencyMs: p95,
      peakRssMiB: peakRss,
    };
  }

  private createSilentLogger(): {
    readonly log: (...args: readonly unknown[]) => void;
    readonly error: (...args: readonly unknown[]) => void;
  } {
    return {
      log: () => {},
      error: () => {},
    };
  }

  private async withPlaywriterSession<T>(
    ExecutorCtor: PlaywriterExecutorCtor,
    chromeExe: string,
    opts: {
      readonly viewport?: { readonly width: number; readonly height: number };
      readonly deviceScaleFactor?: number;
    },
    fn: (executor: PlaywriterExecutorInstance, tempRootDir: string) => Promise<T>,
  ): Promise<T> {
    const chrome = await launchIsolatedDirectCdpChrome(chromeExe, opts);
    const executor = new ExecutorCtor({
      cdpConfig: { directCdpUrl: chrome.wsUrl },
      cwd: chrome.tempRootDir,
      logger: this.createSilentLogger(),
    });
    try {
      return await fn(executor, chrome.tempRootDir);
    } finally {
      try {
        await executor.dispose();
      } catch {
        // Best-effort executor cleanup.
      }
      await chrome.close();
    }
  }

  private async runSingle(
    ExecutorCtor: PlaywriterExecutorCtor,
    chromeExe: string,
    scenario: BenchmarkScenarioId,
    fixtureUrl: string,
  ): Promise<BenchmarkScenarioMetric> {
    const started = performance.now();

    switch (scenario) {
      case "synthetic-form-and-validation":
        return await this.runFormScenario(ExecutorCtor, chromeExe, fixtureUrl, started);
      case "high-dpr-scroll-and-clipping-screenshot":
        return await this.runVisualScenario(ExecutorCtor, chromeExe, fixtureUrl, started);
      case "shadow-dom-and-oopif-snapshot-fidelity":
        return await this.runShadowIframeScenario(ExecutorCtor, chromeExe, fixtureUrl, started);
      case "parallel-multi-session-cleanup":
        return await this.runParallelCleanupScenario(ExecutorCtor, chromeExe, fixtureUrl, started);
      case "disconnect-reconnect-and-offline-doctor":
        return await this.runReconnectScenario(ExecutorCtor, chromeExe, fixtureUrl, started);
      case "markdown-extraction-pure-dom-vs-mdream":
        return await this.runMarkdownScenario(ExecutorCtor, chromeExe, fixtureUrl, started);
    }
  }

  private async runFormScenario(
    ExecutorCtor: PlaywriterExecutorCtor,
    chromeExe: string,
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await this.withPlaywriterSession(ExecutorCtor, chromeExe, {}, async (executor) => {
      const code = `
        const page = context.pages()[0] || await context.newPage();
        await page.goto(${JSON.stringify(`${fixtureUrl}/form`)});
        await waitForPageLoad({ page, timeout: 5000 });
        const snap1 = await snapshot({ page, showDiffSinceLastCall: false });
        const findLocator = (snapText, substr) => {
          for (const line of snapText.split("\\n")) {
            if (!line.includes(substr)) continue;
            const refMatch = /\\[ref=(e\\d+)\\]/.exec(line);
            if (refMatch && refMatch[1]) {
              const resolved = refToLocator({ ref: refMatch[1], page });
              if (resolved) return resolved;
            }
            const idMatch = /(\\[(?:data-testid|id)="[^"]+"\\])/.exec(line);
            if (idMatch && idMatch[1]) return idMatch[1];
            const roleMatch = /(role=[a-z]+\\[[^\\]]+\\])/.exec(line);
            if (roleMatch && roleMatch[1]) return roleMatch[1];
          }
          return null;
        };
        let actions = 0;
        let errors = 0;
        const clickBySubstr = async (snapText, substr) => {
          actions += 1;
          const loc = findLocator(snapText, substr);
          if (!loc) { errors += 1; return; }
          await page.locator(loc).click();
        };
        const fillBySubstr = async (snapText, substr, val) => {
          actions += 1;
          const loc = findLocator(snapText, substr);
          if (!loc) { errors += 1; return; }
          await page.locator(loc).fill(val);
        };
        const checkBySubstr = async (snapText, substr) => {
          actions += 1;
          const loc = findLocator(snapText, substr);
          if (!loc) { errors += 1; return; }
          await page.locator(loc).check();
        };

        await clickBySubstr(snap1, "Continue to Shipping");
        const snapErr = await snapshot({ page, showDiffSinceLastCall: false });
        const validationSeen = snapErr.includes("Full Name is required");
        await fillBySubstr(snap1, "Full Name", "Ada Lovelace");
        await fillBySubstr(snap1, "Work Email", "ada@example.org");
        await checkBySubstr(snap1, "Accept Terms");
        await clickBySubstr(snap1, "Continue to Shipping");
        const snap2 = await snapshot({ page, showDiffSinceLastCall: false });
        await fillBySubstr(snap2, "Organization", "Analytical Engine Labs");
        await clickBySubstr(snap2, "Complete Onboarding");
        const receipt = ((await page.locator("#receipt-code").textContent()) || "").trim();
        console.log("__OXI_JSON__" + JSON.stringify({
          validationSeen,
          receipt,
          actions,
          errors,
          snap1Chars: snap1.length
        }) + "__END_OXI_JSON__");
      `;
      const res = await executor.execute(code, { timeout: 20_000 });
      const data = extractJsonMarker(res.text, "__OXI_JSON__");
      const validationSeen = readBoolField(data, "validationSeen");
      const receipt = readStrField(data, "receipt");
      const actions = readNumField(data, "actions", 7);
      const errors = res.isError
        ? Math.max(1, readNumField(data, "errors", 1))
        : readNumField(data, "errors", 0);
      const snap1Chars = readNumField(data, "snap1Chars", 0);
      const succeeded =
        !res.isError && validationSeen && receipt === "OXI-ORDER-2026-8841" && errors === 0;
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;

      return {
        scenario: "synthetic-form-and-validation",
        tool: this.tool,
        status: succeeded ? "passed" : "failed",
        taskSucceeded: succeeded,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: Math.ceil(snap1Chars / 4),
        snapshotFidelityScore: succeeded ? 1 : 0.5,
        actionErrors: errors,
        actionTotal: actions,
        actionErrorRate: actions > 0 ? Math.round((errors / actions) * 1000) / 1000 : 0,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: true,
        ...(res.isError ? { notes: `playwriter error: ${res.text.slice(0, 140)}` } : {}),
      };
    });
  }

  private async runVisualScenario(
    ExecutorCtor: PlaywriterExecutorCtor,
    chromeExe: string,
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await this.withPlaywriterSession(ExecutorCtor, chromeExe, {}, async (executor) => {
      const dashCode = `
        const ctx2 = await context.browser().newContext({
          viewport: { width: 800, height: 600 },
          deviceScaleFactor: 2
        });
        try {
          const page = await ctx2.newPage();
          await page.goto(${JSON.stringify(`${fixtureUrl}/dashboard`)});
          await waitForPageLoad({ page, timeout: 5000 });
          await page.evaluate(() => window.scrollTo(0, 180));
          const before = await page.evaluate(() => ({
            width: window.innerWidth,
            height: window.innerHeight,
            dpr: window.devicePixelRatio || 1,
            scrollY: window.scrollY
          }));
          await screenshotWithAccessibilityLabels({ page });
          const after = await page.evaluate(() => ({
            scrollY: window.scrollY
          }));
          console.log("__OXI_JSON__" + JSON.stringify({ before, after }) + "__END_OXI_JSON__");
        } finally {
          await ctx2.close();
        }
      `;
      const dashRes = await executor.execute(dashCode, { timeout: 25_000 });
      const dashData = extractJsonMarker(dashRes.text, "__OXI_JSON__");
      const beforeObj = isRecord(dashData?.before) ? dashData.before : null;
      const afterObj = isRecord(dashData?.after) ? dashData.after : null;

      const vpWidth = readNumField(beforeObj, "width", 800);
      const vpHeight = readNumField(beforeObj, "height", 600);
      const dpr = readNumField(beforeObj, "dpr", 2);
      const beforeY = readNumField(beforeObj, "scrollY", 180);
      const afterY = readNumField(afterObj, "scrollY", -1);
      const scrollPreserved = Math.abs(afterY - beforeY) <= 1;

      const shot = dashRes.screenshots[0];
      let pixelWidth = 0;
      let pixelHeight = 0;
      let dprDimensionMatch = false;
      let labelCount = 0;
      let snapTokens = 0;

      if (shot !== undefined && shot.base64.length > 0) {
        const pngBytes = Buffer.from(shot.base64, "base64");
        const dims = readPngDimensions(pngBytes);
        pixelWidth = dims.width;
        pixelHeight = dims.height;
        const expectedW = Math.round(vpWidth * dpr);
        const expectedH = Math.round(vpHeight * dpr);
        dprDimensionMatch =
          Math.abs(pixelWidth - expectedW) <= 1 && Math.abs(pixelHeight - expectedH) <= 1;
        labelCount = shot.labelCount;
        snapTokens = Math.ceil(shot.snapshot.length / 4);
      }

      // Also test strict CSP (`style-src 'none'; style-src-attr 'none'`).
      const cspCode = `
        const ctx2 = await context.browser().newContext({
          viewport: { width: 800, height: 600 },
          deviceScaleFactor: 2
        });
        try {
          const page = await ctx2.newPage();
          await page.goto(${JSON.stringify(`${fixtureUrl}/dashboard-strict-csp`)});
          await waitForPageLoad({ page, timeout: 5000 });
          await page.evaluate(() => {
            window.__cspCount = 0;
            document.addEventListener("securitypolicyviolation", () => {
              window.__cspCount += 1;
            });
          });
          await screenshotWithAccessibilityLabels({ page });
          const cspViolations = await page.evaluate(() => window.__cspCount || 0);
          console.log("__OXI_JSON__" + JSON.stringify({ cspViolations }) + "__END_OXI_JSON__");
        } finally {
          await ctx2.close();
        }
      `;
      const cspRes = await executor.execute(cspCode, { timeout: 25_000 });
      const cspData = extractJsonMarker(cspRes.text, "__OXI_JSON__");
      const cspViolations = readNumField(cspData, "cspViolations", 0);
      const strictCspOk = !cspRes.isError && cspRes.screenshots.length > 0 && cspViolations === 0;

      const visualPass =
        !dashRes.isError &&
        shot !== undefined &&
        dprDimensionMatch &&
        scrollPreserved &&
        strictCspOk &&
        labelCount >= 4;

      const errors =
        (dashRes.isError ? 1 : 0) +
        (cspRes.isError ? 1 : 0) +
        (!visualPass && !dashRes.isError && !cspRes.isError ? 1 : 0);
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;

      return {
        scenario: "high-dpr-scroll-and-clipping-screenshot",
        tool: this.tool,
        status: visualPass ? "passed" : "failed",
        taskSucceeded: visualPass,
        screenshotFidelityPass: visualPass,
        viewportDprMismatch: !dprDimensionMatch,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: scrollPreserved,
        snapshotTokensApprox: snapTokens,
        snapshotFidelityScore: visualPass ? 1 : 0.5,
        actionErrors: errors,
        actionTotal: 2,
        actionErrorRate: Math.round((errors / 2) * 1000) / 1000,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: true,
        notes: `png=${pixelWidth}x${pixelHeight} expected=${Math.round(vpWidth * dpr)}x${Math.round(vpHeight * dpr)} dpr=${dpr} scroll=${beforeY}->${afterY} labels=${labelCount} cspViolations=${cspViolations}`,
      };
    });
  }

  private async runShadowIframeScenario(
    ExecutorCtor: PlaywriterExecutorCtor,
    chromeExe: string,
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await this.withPlaywriterSession(ExecutorCtor, chromeExe, {}, async (executor) => {
      const code = `
        const page = context.pages()[0] || await context.newPage();
        await page.goto(${JSON.stringify(`${fixtureUrl}/shadow-iframe`)});
        await waitForPageLoad({ page, timeout: 5000 });
        const snap = await snapshot({ page, showDiffSinceLastCall: false });
        const hasShadowButton = snap.includes("Apply Shadow Filter");
        const hasNestedShadow = snap.includes("Approve Nested");
        const hasIframeButton = snap.includes("Confirm Invoice");

        const findLocator = (snapText, substr) => {
          for (const line of snapText.split("\\n")) {
            if (!line.includes(substr)) continue;
            const refMatch = /\\[ref=(e\\d+)\\]/.exec(line);
            if (refMatch && refMatch[1]) {
              const resolved = refToLocator({ ref: refMatch[1], page });
              if (resolved) return resolved;
            }
            const idMatch = /(\\[(?:data-testid|id)="[^"]+"\\])/.exec(line);
            if (idMatch && idMatch[1]) return idMatch[1];
            const roleMatch = /(role=[a-z]+\\[[^\\]]+\\])/.exec(line);
            if (roleMatch && roleMatch[1]) return roleMatch[1];
          }
          return null;
        };

        let actions = 0;
        let errors = 0;
        for (const label of ["Apply Shadow Filter", "Approve Nested", "Confirm Invoice"]) {
          actions += 1;
          const loc = findLocator(snap, label);
          if (!loc) {
            errors += 1;
            continue;
          }
          try {
            await page.locator(loc).click({ timeout: 2500 });
          } catch {
            errors += 1;
          }
        }

        await page.goto(${JSON.stringify(`${fixtureUrl}/mutations`)});
        await waitForPageLoad({ page, timeout: 5000 });
        await snapshot({ page, showDiffSinceLastCall: false });
        const unchanged = await snapshot({ page, showDiffSinceLastCall: true });
        await page.locator("#btn-mutate-row").click();
        const changed = await snapshot({ page, showDiffSinceLastCall: true });
        const diffWorks =
          unchanged.includes("No changes") && changed.includes("updated-state");

        console.log("__OXI_JSON__" + JSON.stringify({
          hasShadowButton,
          hasNestedShadow,
          hasIframeButton,
          diffWorks,
          actions,
          errors,
          snapChars: snap.length
        }) + "__END_OXI_JSON__");
      `;
      const res = await executor.execute(code, { timeout: 25_000 });
      const data = extractJsonMarker(res.text, "__OXI_JSON__");
      const hasShadowButton = readBoolField(data, "hasShadowButton");
      const hasNestedShadow = readBoolField(data, "hasNestedShadow");
      const hasIframeButton = readBoolField(data, "hasIframeButton");
      const diffWorks = readBoolField(data, "diffWorks");
      const actions = readNumField(data, "actions", 3);
      const errors = res.isError
        ? Math.max(1, readNumField(data, "errors", 1))
        : readNumField(data, "errors", 0);
      const snapChars = readNumField(data, "snapChars", 0);

      const hits = [hasShadowButton, hasNestedShadow, hasIframeButton, diffWorks].filter(
        Boolean,
      ).length;
      const fidelity = hits / 4;
      const succeeded = !res.isError && hits === 4 && errors === 0;
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;

      return {
        scenario: "shadow-dom-and-oopif-snapshot-fidelity",
        tool: this.tool,
        status: succeeded ? "passed" : "failed",
        taskSucceeded: succeeded,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: Math.ceil(snapChars / 4),
        snapshotFidelityScore: fidelity,
        actionErrors: errors,
        actionTotal: actions,
        actionErrorRate: actions > 0 ? Math.round((errors / actions) * 1000) / 1000 : 0,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: true,
        notes: `shadow=${hasShadowButton} nestedShadow=${hasNestedShadow} iframe=${hasIframeButton} smartDiff=${diffWorks} clickErrors=${errors}`,
      };
    });
  }

  private async runParallelCleanupScenario(
    ExecutorCtor: PlaywriterExecutorCtor,
    chromeExe: string,
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    const sessionCount = 3;
    const tabsPerSession = 2;
    let survivingOwnedTabs = 0;
    let errors = 0;
    let actions = 0;

    const sessions = await Promise.all(
      Array.from({ length: sessionCount }, async () => {
        const chrome = await launchIsolatedDirectCdpChrome(chromeExe);
        const executor = new ExecutorCtor({
          cdpConfig: { directCdpUrl: chrome.wsUrl },
          cwd: chrome.tempRootDir,
          logger: this.createSilentLogger(),
        });
        return { chrome, executor };
      }),
    );

    try {
      await Promise.all(
        sessions.map(async ({ executor }, sIdx) => {
          const code = `
            const pages = [];
            for (let t = 0; t < ${tabsPerSession}; t += 1) {
              const p = t === 0 && context.pages()[0] ? context.pages()[0] : await context.newPage();
              pages.push(p);
            }
            let act = 0;
            let err = 0;
            await Promise.all(pages.map(async (p, tIdx) => {
              act += 1;
              try {
                await p.goto(${JSON.stringify(`${fixtureUrl}/parallel-tab?id=playwriter-s${sIdx}-t`)} + tIdx);
                await p.locator("#ping-btn").click();
              } catch {
                err += 1;
              }
            }));
            for (const p of pages) {
              await p.close();
            }
            const surviving = context.pages().filter((p) => !p.isClosed()).length;
            console.log("__OXI_JSON__" + JSON.stringify({ act, err, surviving }) + "__END_OXI_JSON__");
          `;
          const res = await executor.execute(code, { timeout: 25_000 });
          const data = extractJsonMarker(res.text, "__OXI_JSON__");
          actions += readNumField(data, "act", tabsPerSession);
          errors += res.isError
            ? Math.max(1, readNumField(data, "err", 1))
            : readNumField(data, "err", 0);
          survivingOwnedTabs += readNumField(data, "surviving", 0);
        }),
      );
    } finally {
      await Promise.all(
        sessions.map(async ({ executor, chrome }) => {
          try {
            await executor.dispose();
          } catch {
            // Best-effort cleanup.
          }
          await chrome.close();
        }),
      );
    }

    const succeeded = survivingOwnedTabs === 0 && errors === 0;
    const latencyMs = Math.round((performance.now() - started) * 100) / 100;
    return {
      scenario: "parallel-multi-session-cleanup",
      tool: this.tool,
      status: succeeded ? "passed" : "failed",
      taskSucceeded: succeeded,
      screenshotFidelityPass: true,
      viewportDprMismatch: false,
      clippedBadgeCount: 0,
      scrollOffsetPreserved: true,
      snapshotTokensApprox: 0,
      snapshotFidelityScore: succeeded ? 1 : 0,
      actionErrors: errors,
      actionTotal: actions,
      actionErrorRate: actions > 0 ? Math.round((errors / actions) * 1000) / 1000 : 0,
      latencyMs,
      p50LatencyMs: latencyMs,
      p95LatencyMs: latencyMs,
      peakRssMiB: currentRssMiB(),
      survivingOwnedTabs,
      reconnectRecovered: true,
      notes: `sessions=${sessionCount} tabs=${sessionCount * tabsPerSession} (direct CDP mode)`,
    };
  }

  private async runReconnectScenario(
    ExecutorCtor: PlaywriterExecutorCtor,
    chromeExe: string,
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await this.withPlaywriterSession(ExecutorCtor, chromeExe, {}, async (executor) => {
      const beforeRes = await executor.execute(
        `
        const page = context.pages()[0] || await context.newPage();
        await page.goto(${JSON.stringify(`${fixtureUrl}/mutations`)});
        await waitForPageLoad({ page, timeout: 5000 });
        const snap = await snapshot({ page, showDiffSinceLastCall: false });
        console.log("__OXI_JSON__" + JSON.stringify({ beforeLen: snap.length }) + "__END_OXI_JSON__");
        `,
        { timeout: 15_000 },
      );
      const beforeData = extractJsonMarker(beforeRes.text, "__OXI_JSON__");
      const beforeLen = readNumField(beforeData, "beforeLen", 0);

      // Reset connection using playwriter's built-in reconnect/reset path.
      await executor.reset();

      const afterRes = await executor.execute(
        `
        const page = context.pages().find((p) => p.url().includes("/mutations")) || context.pages()[0];
        if (!page) {
          console.log("__OXI_JSON__" + JSON.stringify({ recovered: false, afterLen: 0 }) + "__END_OXI_JSON__");
        } else {
          await page.locator("#btn-toast").click();
          const snap = await snapshot({ page, showDiffSinceLastCall: false });
          console.log("__OXI_JSON__" + JSON.stringify({
            recovered: snap.includes("Toast notification #1"),
            afterLen: snap.length
          }) + "__END_OXI_JSON__");
        }
        `,
        { timeout: 15_000 },
      );
      const afterData = extractJsonMarker(afterRes.text, "__OXI_JSON__");
      const recovered =
        !beforeRes.isError &&
        !afterRes.isError &&
        beforeLen > 0 &&
        readBoolField(afterData, "recovered");
      const afterLen = readNumField(afterData, "afterLen", 0);

      const latencyMs = Math.round((performance.now() - started) * 100) / 100;
      return {
        scenario: "disconnect-reconnect-and-offline-doctor",
        tool: this.tool,
        status: recovered ? "passed" : "failed",
        taskSucceeded: recovered,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: Math.ceil(afterLen / 4),
        snapshotFidelityScore: recovered ? 1 : 0,
        actionErrors: recovered ? 0 : 1,
        actionTotal: 2,
        actionErrorRate: recovered ? 0 : 0.5,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: recovered,
      };
    });
  }

  private async runMarkdownScenario(
    ExecutorCtor: PlaywriterExecutorCtor,
    chromeExe: string,
    fixtureUrl: string,
    started: number,
  ): Promise<BenchmarkScenarioMetric> {
    return await this.withPlaywriterSession(ExecutorCtor, chromeExe, {}, async (executor) => {
      const code = `
        const page = context.pages()[0] || await context.newPage();
        await page.goto(${JSON.stringify(`${fixtureUrl}/docs-markdown`)});
        await waitForPageLoad({ page, timeout: 5000 });
        const rawHtmlChars = (await page.content()).length;
        const t0 = Date.now();
        const md = await getPageMarkdown({ page, showDiffSinceLastCall: false });
        const extractMs = Date.now() - t0;
        const mdB64 = Buffer.from(md, "utf8").toString("base64");
        console.log("__OXI_JSON__" + JSON.stringify({ extractMs, rawHtmlChars, mdB64 }) + "__END_OXI_JSON__");
      `;
      const res = await executor.execute(code, { timeout: 20_000 });
      const data = extractJsonMarker(res.text, "__OXI_JSON__");
      const extractMs = readNumField(data, "extractMs", 0);
      const mdB64 = readStrField(data, "mdB64", "");
      const mdText = mdB64.length > 0 ? Buffer.from(mdB64, "base64").toString("utf8") : "";
      const rawHtml = buildDocsMarkdownFixtureHtml();

      const evalResult = evaluateMarkdownFidelity(mdText, rawHtml, extractMs);
      this.latestReadabilityEval = evalResult;

      const succeeded =
        !res.isError &&
        mdText.length > 0 &&
        evalResult.score >= 0.95 &&
        evalResult.bloatLeaks.length === 0;
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;

      return {
        scenario: "markdown-extraction-pure-dom-vs-mdream",
        tool: this.tool,
        status: succeeded ? "passed" : "failed",
        taskSucceeded: succeeded,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: evalResult.approxTokens,
        snapshotFidelityScore: evalResult.score,
        markdownFidelityScore: evalResult.score,
        markdownTokenReductionPct: evalResult.tokenReductionPct,
        actionErrors: res.isError ? 1 : 0,
        actionTotal: 1,
        actionErrorRate: res.isError ? 1 : 0,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: 0,
        reconnectRecovered: true,
        notes: `Readability getPageMarkdown: extractMs=${evalResult.latencyMs} hits=${evalResult.requiredHits}/${evalResult.requiredTotal} shadow=${evalResult.shadowDomCaptured} leaks=${evalResult.bloatLeaks.length}`,
      };
    });
  }
}

function buildToolAggregate(
  tool: BenchmarkToolId,
  availability: {
    readonly available: boolean;
    readonly version?: string;
    readonly reason?: string;
  },
  metrics: readonly BenchmarkScenarioMetric[],
): ToolAggregateSummary {
  const executed = metrics.filter((m) => m.status !== "skipped");
  const passed = metrics.filter((m) => m.status === "passed").length;
  const failed = metrics.filter((m) => m.status === "failed").length;
  const skipped = metrics.filter((m) => m.status === "skipped").length;

  const totalActions = executed.reduce((sum, m) => sum + m.actionTotal, 0);
  const totalErrors = executed.reduce((sum, m) => sum + m.actionErrors, 0);
  const tokenMetrics = executed.filter((m) => m.snapshotTokensApprox > 0);
  const avgSnapshotTokens =
    tokenMetrics.length > 0
      ? Math.round(
          tokenMetrics.reduce((sum, m) => sum + m.snapshotTokensApprox, 0) / tokenMetrics.length,
        )
      : 0;

  const latencies = executed.map((m) => m.latencyMs);
  const visualMetrics = executed.filter(
    (m) => m.scenario === "high-dpr-scroll-and-clipping-screenshot",
  );
  const visualPassRate =
    visualMetrics.length > 0
      ? visualMetrics.filter((m) => m.screenshotFidelityPass).length / visualMetrics.length
      : 0;

  const reconnectMetrics = executed.filter(
    (m) => m.scenario === "disconnect-reconnect-and-offline-doctor",
  );
  const reconnectRecovered =
    reconnectMetrics.length > 0 && reconnectMetrics.every((m) => m.reconnectRecovered);

  return {
    tool,
    available: availability.available,
    ...(availability.version !== undefined ? { version: availability.version } : {}),
    ...(availability.reason !== undefined ? { unavailableReason: availability.reason } : {}),
    passed,
    failed,
    skipped,
    taskSuccessRate: executed.length > 0 ? Math.round((passed / executed.length) * 1000) / 1000 : 0,
    visualFidelityPassRate: Math.round(visualPassRate * 1000) / 1000,
    avgSnapshotTokens,
    actionErrorRate: totalActions > 0 ? Math.round((totalErrors / totalActions) * 1000) / 1000 : 0,
    p50LatencyMs: computePercentile(latencies, 0.5),
    p95LatencyMs: computePercentile(latencies, 0.95),
    peakRssMiB: executed.reduce((max, m) => Math.max(max, m.peakRssMiB), 0),
    totalSurvivingOwnedTabs: executed.reduce((sum, m) => sum + m.survivingOwnedTabs, 0),
    reconnectRecovered,
  };
}

export interface RunBenchmarksOptions {
  readonly scenarios?: readonly BenchmarkScenarioId[];
  readonly tools?: readonly BenchmarkToolId[];
  readonly iterations?: number;
  readonly adapters?: readonly BenchmarkToolAdapter[];
  /** Skip probing for a local browser binary (useful when running custom mock adapters). */
  readonly skipBrowserProbe?: boolean;
  /** Optional isolated directory containing `node_modules/playwriter`. */
  readonly playwriterDir?: string;
  /** Optional isolated directory containing `node_modules/@mdream/js`. */
  readonly mdreamDir?: string;
}

/**
 * Execute the local synthetic benchmark suite against `127.0.0.1:0` fixtures with strict
 * `chromiumSandbox: true` enforcement and produce structured JSON + Markdown evaluation data.
 */
export async function runBenchmarkSuite(
  options: RunBenchmarksOptions = {},
): Promise<BenchmarkReport> {
  const scenarios = options.scenarios ?? BENCHMARK_SCENARIOS;
  const iterations = Math.max(1, options.iterations ?? 1);

  const oxiAdapter = new OxiBrowserUseAdapter();
  const pwAdapter = new PlaywrightCoreAdapter();
  const playwriterAdapter = new PlaywriterAdapter(
    options.playwriterDir !== undefined ? { benchDir: options.playwriterDir } : {},
  );

  const allAdapters: readonly BenchmarkToolAdapter[] = options.adapters ?? [
    oxiAdapter,
    pwAdapter,
    playwriterAdapter,
  ];
  const selectedAdapters =
    options.tools !== undefined
      ? allAdapters.filter((a) => options.tools?.includes(a.tool))
      : allAdapters;

  const browserProbe =
    options.skipBrowserProbe === true
      ? ({ available: false, reason: "browser probe skipped by caller" } as const)
      : await probeSandboxedBrowserAvailability();
  const browserChannel = browserProbe.available ? browserProbe.channel : null;

  const server: FixtureServer = startFixtureServer();
  const results: BenchmarkScenarioMetric[] = [];
  const aggregates: ToolAggregateSummary[] = [];

  try {
    const ctx: BenchmarkRunContext = {
      fixtureUrl: server.url,
      iterations,
      browserChannel,
    };

    for (const adapter of selectedAdapters) {
      const avail = await adapter.isAvailable();
      const toolResults: BenchmarkScenarioMetric[] = [];
      for (const scenario of scenarios) {
        const metric = avail.available
          ? await adapter.runScenario(scenario, ctx)
          : skippedMetric(scenario, adapter.tool, avail.reason ?? "tool unavailable");
        toolResults.push(metric);
        results.push(metric);
      }
      aggregates.push(buildToolAggregate(adapter.tool, avail, toolResults));
    }
  } finally {
    server.close();
  }

  // Always compute the offline static HTML-string baseline for objective @mdream/js evaluation.
  const rawDocsHtml = buildDocsMarkdownFixtureHtml();
  const staticStart = performance.now();
  const staticMd = extractStaticHtmlMarkdownBaseline(rawDocsHtml);
  const staticMs = performance.now() - staticStart;
  const staticHtmlBaseline = evaluateMarkdownFidelity(staticMd, rawDocsHtml, staticMs);

  // Optionally measure @mdream/js if isolated MDREAM_BENCH_DIR is provided.
  const mdreamProbe = await loadOptionalMdream(options.mdreamDir);
  let mdreamMinimal: MarkdownFidelityEvaluation | undefined;
  if (mdreamProbe.available && mdreamProbe.api !== undefined) {
    const mdreamStart = performance.now();
    const mdreamOut = mdreamProbe.api.htmlToMarkdown(
      rawDocsHtml,
      mdreamProbe.api.withMinimalPreset(),
    );
    const mdreamMs = performance.now() - mdreamStart;
    mdreamMinimal = evaluateMarkdownFidelity(mdreamOut, rawDocsHtml, mdreamMs);
  }

  const pureDomLive = oxiAdapter.getLatestMarkdownEval();
  const innerTextBaseline = pwAdapter.getLatestInnerTextEval();
  const playwriterReadability = playwriterAdapter.getLatestMarkdownEval();

  let recommendation: string;
  if (pureDomLive !== undefined) {
    const mdreamNote =
      mdreamMinimal !== undefined
        ? ` and @mdream/js@${mdreamProbe.version ?? "unknown"} minimal preset ${(mdreamMinimal.score * 100).toFixed(1)}% (Shadow DOM=${mdreamMinimal.shadowDomCaptured}, bloatLeaks=${mdreamMinimal.bloatLeaks.length}, latency=${mdreamMinimal.latencyMs}ms)`
        : "";
    recommendation =
      pureDomLive.score >= 0.95 && pureDomLive.bloatLeaks.length === 0
        ? `Pure-DOM Shadow-piercing getPageMarkdown achieved ${(pureDomLive.score * 100).toFixed(1)}% semantic fidelity (Shadow DOM=${pureDomLive.shadowDomCaptured}, bloatLeaks=${pureDomLive.bloatLeaks.length}, tokenReduction=${pureDomLive.tokenReductionPct}%, latency=${pureDomLive.latencyMs}ms) vs static HTML-string baseline ${(staticHtmlBaseline.score * 100).toFixed(1)}% (bloatLeaks=${staticHtmlBaseline.bloatLeaks.length})${mdreamNote}. Keep zero-dependency pure-DOM extraction as default.`
        : `Pure-DOM extractor scored ${(pureDomLive.score * 100).toFixed(1)}% (missing: ${pureDomLive.missingRequired.join(", ")}); investigate gaps before deciding on @mdream/js.`;
  } else {
    recommendation = `Browser execution skipped (${browserProbe.available ? "n/a" : browserProbe.reason}); static HTML baseline scored ${(staticHtmlBaseline.score * 100).toFixed(1)}% (bloatLeaks=${staticHtmlBaseline.bloatLeaks.length}). Run on a sandbox-capable host for live pure-DOM Shadow-piercing measurements.`;
  }

  return {
    suite: "oxi-browser-use-benchmarks",
    generatedAt: new Date().toISOString(),
    sandboxEnforced: true,
    browserChannel,
    iterations,
    scenarios,
    results,
    aggregates,
    markdownEvaluation: {
      ...(pureDomLive !== undefined ? { pureDomLive } : {}),
      staticHtmlBaseline,
      ...(innerTextBaseline !== undefined ? { innerTextBaseline } : {}),
      ...(playwriterReadability !== undefined ? { playwriterReadability } : {}),
      ...(mdreamMinimal !== undefined ? { mdreamMinimal } : {}),
      ...(mdreamProbe.version !== undefined ? { mdreamVersion: mdreamProbe.version } : {}),
      recommendation,
    },
  };
}

/**
 * Format a `BenchmarkReport` into a concise GitHub-Flavored Markdown summary.
 */
export function formatBenchmarkMarkdownReport(report: BenchmarkReport): string {
  const lines: string[] = [
    "# Oxi Browser Use Comparative Benchmark Report",
    "",
    `- **Generated:** ${report.generatedAt}`,
    `- **Chromium Sandbox Enforced:** \`${report.sandboxEnforced}\``,
    `- **Browser Channel:** \`${report.browserChannel ?? "unavailable (browser scenarios skipped)"}\``,
    `- **Iterations:** ${report.iterations}`,
    "",
    "## Tool Summary",
    "",
    "| Tool | Status | Success Rate | Visual Fidelity | Avg Tokens | Error Rate | p50 (ms) | p95 (ms) | Peak RSS (MiB) | Surviving Tabs | Reconnect |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  ];

  for (const agg of report.aggregates) {
    const label = agg.version !== undefined ? `${agg.tool}@${agg.version}` : agg.tool;
    const status = agg.available
      ? `${agg.passed}P/${agg.failed}F/${agg.skipped}S`
      : `skipped (${agg.unavailableReason ?? "unavailable"})`;
    lines.push(
      `| ${label} | ${status} | ${(agg.taskSuccessRate * 100).toFixed(1)}% | ${(agg.visualFidelityPassRate * 100).toFixed(1)}% | ${agg.avgSnapshotTokens} | ${(agg.actionErrorRate * 100).toFixed(1)}% | ${agg.p50LatencyMs} | ${agg.p95LatencyMs} | ${agg.peakRssMiB} | ${agg.totalSurvivingOwnedTabs} | ${agg.reconnectRecovered ? "pass" : "n/a"} |`,
    );
  }

  lines.push(
    "",
    "## Scenario Breakdown",
    "",
    "| Scenario | Tool | Status | Visual | DPR Mismatch | Clipped Badges | Tokens | Fidelity | p50 (ms) | p95 (ms) | Notes |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  );

  for (const row of report.results) {
    const notes = row.skipReason ?? row.notes ?? "";
    const visualCell =
      row.status === "skipped" ? "n/a" : row.screenshotFidelityPass ? "pass" : "fail";
    lines.push(
      `| ${row.scenario} | ${row.tool} | ${row.status} | ${visualCell} | ${row.viewportDprMismatch ? "yes" : "no"} | ${row.clippedBadgeCount} | ${row.snapshotTokensApprox} | ${(row.snapshotFidelityScore * 100).toFixed(1)}% | ${row.p50LatencyMs} | ${row.p95LatencyMs} | ${notes.replaceAll("|", "\\|")} |`,
    );
  }

  lines.push(
    "",
    "## Markdown Extraction Evaluation (`getPageMarkdown` Pure-DOM vs Baselines)",
    "",
    "| Extractor | Fidelity | Required Hits | Bloat Leaks | Shadow DOM | Approx Tokens | Token Reduction | Latency (ms) |",
    "| --- | --- | --- | --- | --- | --- | --- | --- |",
  );

  const mdRows: { readonly label: string; readonly evalData: MarkdownFidelityEvaluation }[] = [];
  if (report.markdownEvaluation.pureDomLive !== undefined) {
    mdRows.push({
      label: "oxi-browser-use pure-DOM (live Shadow-piercing)",
      evalData: report.markdownEvaluation.pureDomLive,
    });
  }
  if (report.markdownEvaluation.mdreamMinimal !== undefined) {
    mdRows.push({
      label: `@mdream/js@${report.markdownEvaluation.mdreamVersion ?? "unknown"} (minimal preset on raw HTML)`,
      evalData: report.markdownEvaluation.mdreamMinimal,
    });
  }
  if (report.markdownEvaluation.playwriterReadability !== undefined) {
    mdRows.push({
      label: "playwriter getPageMarkdown (Mozilla Readability)",
      evalData: report.markdownEvaluation.playwriterReadability,
    });
  }
  mdRows.push({
    label: "static HTML-string baseline (no Shadow DOM / CSS visibility)",
    evalData: report.markdownEvaluation.staticHtmlBaseline,
  });
  if (report.markdownEvaluation.innerTextBaseline !== undefined) {
    mdRows.push({
      label: "playwright-core raw innerText baseline",
      evalData: report.markdownEvaluation.innerTextBaseline,
    });
  }

  for (const entry of mdRows) {
    const e = entry.evalData;
    lines.push(
      `| ${entry.label} | ${(e.score * 100).toFixed(1)}% | ${e.requiredHits}/${e.requiredTotal} | ${e.bloatLeaks.length} | ${e.shadowDomCaptured ? "yes" : "no"} | ${e.approxTokens} | ${e.tokenReductionPct}% | ${e.latencyMs} |`,
    );
  }

  lines.push("", `**Evaluation Finding:** ${report.markdownEvaluation.recommendation}`);
  return lines.join("\n");
}
