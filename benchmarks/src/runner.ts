// SPDX-License-Identifier: Apache-2.0

import {
  captureAccessibilitySnapshot,
  captureCleanScreenshot,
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
  readonly recommendation: string;
}

export interface ToolAggregateSummary {
  readonly tool: BenchmarkToolId;
  readonly available: boolean;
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
  isAvailable(): Promise<{ readonly available: boolean; readonly reason?: string }>;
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

  async isAvailable(): Promise<{ readonly available: boolean; readonly reason?: string }> {
    const probe = await probeSandboxedBrowserAvailability();
    if (probe.available) {
      return { available: true };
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
          notes: `png=${labeled.pixelWidth}x${labeled.pixelHeight} dpr=${labeled.devicePixelRatio} badges=${labeled.badges.length} clipped=${labeled.clippedBadgeCount}`,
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

  async isAvailable(): Promise<{ readonly available: boolean; readonly reason?: string }> {
    const probe = await probeSandboxedBrowserAvailability();
    if (probe.available) {
      return { available: true };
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
        await page.getByLabel("Full Name", { exact: true }).fill("Ada Lovelace");
        await page.getByLabel("Work Email", { exact: true }).fill("ada@example.org");
        await page.getByLabel("Accept Terms of Service", { exact: true }).check();
        await page.getByRole("button", { name: "Continue to Shipping" }).click();
        await page.getByLabel("Organization", { exact: true }).fill("Analytical Engine Labs");
        await page.getByRole("button", { name: "Complete Onboarding" }).click();
        const receipt = (await page.locator("#receipt-code").textContent())?.trim() ?? "";
        const ok = receipt === "OXI-ORDER-2026-8841";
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
          const dprOk = dims.width === 1600 && dims.height === 1200;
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
            actionTotal: 1,
            actionErrorRate: dprOk && scrollOk ? 0 : 1,
            latencyMs,
            p50LatencyMs: latencyMs,
            p95LatencyMs: latencyMs,
            peakRssMiB: currentRssMiB(),
            survivingOwnedTabs: 0,
            reconnectRecovered: true,
            notes: `raw screenshot without a11y labels (${dims.width}x${dims.height})`,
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
        const score = [hasShadow, hasNested, hasIframe].filter(Boolean).length / 3;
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
          notes: `iframeExpanded=${hasIframe}`,
        };
      });
    }

    if (scenario === "parallel-multi-session-cleanup") {
      const handles = await Promise.all(
        Array.from({ length: 3 }, () =>
          launchIsolatedSandboxedBrowser({ headless: true, autoDetectChannel: true }),
        ),
      );
      let surviving = 0;
      try {
        await Promise.all(
          handles.map(async (h, idx) => {
            await h.page.goto(`${fixtureUrl}/parallel-tab?id=pw-${idx}`);
            await h.page.locator("#ping-btn").click();
            await h.page.close();
            surviving += h.context.pages().filter((p) => !p.isClosed()).length;
          }),
        );
      } finally {
        await Promise.all(handles.map((h) => h.close()));
      }
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;
      return {
        scenario,
        tool: this.tool,
        status: surviving === 0 ? "passed" : "failed",
        taskSucceeded: surviving === 0,
        screenshotFidelityPass: true,
        viewportDprMismatch: false,
        clippedBadgeCount: 0,
        scrollOffsetPreserved: true,
        snapshotTokensApprox: 0,
        snapshotFidelityScore: surviving === 0 ? 1 : 0,
        actionErrors: 0,
        actionTotal: 3,
        actionErrorRate: 0,
        latencyMs,
        p50LatencyMs: latencyMs,
        p95LatencyMs: latencyMs,
        peakRssMiB: currentRssMiB(),
        survivingOwnedTabs: surviving,
        reconnectRecovered: true,
      };
    }

    if (scenario === "disconnect-reconnect-and-offline-doctor") {
      return await runWithSandboxedBrowser(async ({ page }) => {
        await page.goto(`${fixtureUrl}/mutations`);
        const cdp = await page.context().newCDPSession(page);
        await cdp.detach();
        const freshCdp = await page.context().newCDPSession(page);
        const ver = await freshCdp.send("Browser.getVersion").catch(() => null);
        const recovered = ver !== null;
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
          snapshotTokensApprox: 0,
          snapshotFidelityScore: recovered ? 1 : 0,
          actionErrors: recovered ? 0 : 1,
          actionTotal: 1,
          actionErrorRate: recovered ? 0 : 1,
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

/**
 * Optional comparative adapter for external `playwriter` installations.
 * Auto-skips cleanly with explicit status when `playwriter` is not installed.
 */
export class PlaywriterAdapter implements BenchmarkToolAdapter {
  readonly tool = "playwriter" as const;

  async isAvailable(): Promise<{ readonly available: boolean; readonly reason?: string }> {
    const bin = Bun.which("playwriter");
    if (bin === null) {
      return {
        available: false,
        reason: "external tool 'playwriter' is not installed on this host",
      };
    }
    return {
      available: false,
      reason: `external 'playwriter' CLI found at ${bin} but requires an active external extension session`,
    };
  }

  async runScenario(
    scenario: BenchmarkScenarioId,
    _ctx: BenchmarkRunContext,
  ): Promise<BenchmarkScenarioMetric> {
    const avail = await this.isAvailable();
    return skippedMetric(
      scenario,
      this.tool,
      avail.reason ?? "external tool 'playwriter' unavailable",
    );
  }
}

function buildToolAggregate(
  tool: BenchmarkToolId,
  availability: { readonly available: boolean; readonly reason?: string },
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
  const playwriterAdapter = new PlaywriterAdapter();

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

  const pureDomLive = oxiAdapter.getLatestMarkdownEval();
  const innerTextBaseline = pwAdapter.getLatestInnerTextEval();

  let recommendation: string;
  if (pureDomLive !== undefined) {
    recommendation =
      pureDomLive.score >= 0.95 && pureDomLive.bloatLeaks.length === 0
        ? `Pure-DOM Shadow-piercing getPageMarkdown achieved ${(pureDomLive.score * 100).toFixed(1)}% semantic fidelity (Shadow DOM=${pureDomLive.shadowDomCaptured}, bloatLeaks=${pureDomLive.bloatLeaks.length}, tokenReduction=${pureDomLive.tokenReductionPct}%, latency=${pureDomLive.latencyMs}ms) vs static HTML-string baseline ${(staticHtmlBaseline.score * 100).toFixed(1)}% (bloatLeaks=${staticHtmlBaseline.bloatLeaks.length}). No immediate need to add @mdream/js dependency unless offline HTML-file streaming without a live DOM becomes a requirement.`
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
    const status = agg.available
      ? `${agg.passed}P/${agg.failed}F/${agg.skipped}S`
      : `skipped (${agg.unavailableReason ?? "unavailable"})`;
    lines.push(
      `| ${agg.tool} | ${status} | ${(agg.taskSuccessRate * 100).toFixed(1)}% | ${(agg.visualFidelityPassRate * 100).toFixed(1)}% | ${agg.avgSnapshotTokens} | ${(agg.actionErrorRate * 100).toFixed(1)}% | ${agg.p50LatencyMs} | ${agg.p95LatencyMs} | ${agg.peakRssMiB} | ${agg.totalSurvivingOwnedTabs} | ${agg.reconnectRecovered ? "pass" : "n/a"} |`,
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
