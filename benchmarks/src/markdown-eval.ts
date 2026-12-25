// SPDX-License-Identifier: Apache-2.0

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  getCleanHTML,
  getPageMarkdown,
  launchIsolatedSandboxedBrowser,
  probeSandboxedBrowserAvailability,
  waitForPageLoad,
} from "../../packages/executor/src/index.ts";
import {
  evaluateMarkdownAgainstSpec,
  extractStaticHtmlMarkdownBaseline,
  type FixtureServer,
  MARKDOWN_EVAL_FIXTURES,
  type MarkdownFixtureId,
  type MarkdownFixtureSpec,
  type MarkdownSpecEvaluation,
  startFixtureServer,
} from "./fixtures.ts";

export type MarkdownExtractorId =
  | "oxi-pure-dom"
  | "static-html-baseline"
  | "playwright-inner-text"
  | "mdream-minimal-raw-html"
  | "mdream-default-raw-html"
  | "mdream-minimal-clean-dom";

export interface MdreamRuntimeApi {
  readonly version: string;
  readonly htmlToMarkdown: (html: string, options?: Record<string, unknown>) => string;
  readonly withMinimalPreset: (options?: Record<string, unknown>) => Record<string, unknown>;
}

export interface MdreamProbeResult {
  readonly available: boolean;
  readonly version?: string;
  readonly api?: MdreamRuntimeApi;
  readonly reason?: string;
}

export interface MarkdownEvalRow {
  readonly fixtureId: MarkdownFixtureId;
  readonly fixtureTitle: string;
  readonly extractor: MarkdownExtractorId;
  readonly extractorLabel: string;
  readonly status: "measured" | "skipped";
  readonly skipReason?: string;
  readonly evaluation?: MarkdownSpecEvaluation;
  readonly p50LatencyMs: number;
  readonly p95LatencyMs: number;
}

export interface MarkdownExtractorAggregate {
  readonly extractor: MarkdownExtractorId;
  readonly extractorLabel: string;
  readonly measuredFixtures: number;
  readonly skippedFixtures: number;
  readonly avgFidelityScore: number;
  readonly totalRequiredHits: number;
  readonly totalRequired: number;
  readonly totalBloatLeaks: number;
  readonly totalShadowHits: number;
  readonly totalShadow: number;
  readonly shadowCoveragePct: number;
  readonly totalIframeHits: number;
  readonly totalIframe: number;
  readonly iframeCoveragePct: number;
  readonly avgTokens: number;
  readonly avgTokenReductionPct: number;
  readonly avgP50LatencyMs: number;
  readonly avgP95LatencyMs: number;
}

export interface MarkdownEvalReport {
  readonly suite: "oxi-browser-use-markdown-eval";
  readonly generatedAt: string;
  readonly sandboxEnforced: true;
  readonly browserChannel: string | null;
  readonly iterations: number;
  readonly mdreamAvailable: boolean;
  readonly mdreamVersion: string | null;
  readonly mdreamUnavailableReason?: string;
  readonly fixtures: readonly {
    readonly id: MarkdownFixtureId;
    readonly title: string;
    readonly route: string;
    readonly requiredCount: number;
    readonly shadowCount: number;
    readonly iframeCount: number;
    readonly forbiddenBloatCount: number;
  }[];
  readonly results: readonly MarkdownEvalRow[];
  readonly aggregates: readonly MarkdownExtractorAggregate[];
  readonly recommendation: string;
}

export interface RunMarkdownEvalOptions {
  readonly fixtures?: readonly MarkdownFixtureId[];
  readonly iterations?: number;
  /** Optional isolated temp directory containing `node_modules/@mdream/js`. Defaults to `process.env.MDREAM_BENCH_DIR`. */
  readonly mdreamDir?: string;
  /** Skip browser probe and run only offline/static extractors (useful for fast unit tests). */
  readonly skipBrowserProbe?: boolean;
}

const EXTRACTOR_LABELS: Readonly<Record<MarkdownExtractorId, string>> = {
  "oxi-pure-dom": "oxi-browser-use getPageMarkdown (pure-DOM Shadow-piercing)",
  "static-html-baseline": "Static HTML-string baseline (no Shadow DOM / CSS visibility)",
  "playwright-inner-text": "playwright-core body.innerText() baseline",
  "mdream-minimal-raw-html": "@mdream/js (minimal preset on raw HTML)",
  "mdream-default-raw-html": "@mdream/js (default on raw HTML)",
  "mdream-minimal-clean-dom": "@mdream/js (minimal preset on live Shadow-pierced getCleanHTML)",
};

const ALL_EXTRACTORS: readonly MarkdownExtractorId[] = [
  "oxi-pure-dom",
  "static-html-baseline",
  "playwright-inner-text",
  "mdream-minimal-raw-html",
  "mdream-default-raw-html",
  "mdream-minimal-clean-dom",
];

function computeEvalPercentile(values: readonly number[], percentile: number): number {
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function readPackageVersion(pkgJsonPath: string): string {
  try {
    const parsed: unknown = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
    if (isRecord(parsed) && typeof parsed.version === "string" && parsed.version.length > 0) {
      return parsed.version;
    }
  } catch {
    // Fall back to unknown if unreadable.
  }
  return "unknown";
}

/**
 * Dynamically load optional `@mdream/js` strictly from an isolated benchmark directory
 * (`MDREAM_BENCH_DIR`), keeping repository `package.json` and `bun.lock` free of `@mdream/js`.
 */
export async function loadOptionalMdream(explicitDir?: string): Promise<MdreamProbeResult> {
  const benchDir = (explicitDir ?? process.env.MDREAM_BENCH_DIR ?? "").trim();
  if (benchDir.length === 0) {
    return {
      available: false,
      reason: "MDREAM_BENCH_DIR not set; external @mdream/js comparator skipped",
    };
  }

  const pkgRoot = join(benchDir, "node_modules", "@mdream", "js");
  const indexEntry = join(pkgRoot, "dist", "index.mjs");
  const minimalEntry = join(pkgRoot, "dist", "preset", "minimal.mjs");
  const pkgJsonPath = join(pkgRoot, "package.json");

  if (!existsSync(indexEntry) || !existsSync(minimalEntry)) {
    return {
      available: false,
      reason: `@mdream/js not found under MDREAM_BENCH_DIR (${pkgRoot})`,
    };
  }

  try {
    const indexMod: unknown = await import(pathToFileURL(indexEntry).href);
    const minimalMod: unknown = await import(pathToFileURL(minimalEntry).href);
    if (
      !isRecord(indexMod) ||
      typeof indexMod.htmlToMarkdown !== "function" ||
      !isRecord(minimalMod) ||
      typeof minimalMod.withMinimalPreset !== "function"
    ) {
      return {
        available: false,
        reason: `@mdream/js at ${pkgRoot} did not export expected htmlToMarkdown/withMinimalPreset functions`,
      };
    }

    const htmlToMarkdownFn = indexMod.htmlToMarkdown as (
      html: string,
      options?: Record<string, unknown>,
    ) => string;
    const withMinimalPresetFn = minimalMod.withMinimalPreset as (
      options?: Record<string, unknown>,
    ) => Record<string, unknown>;

    const version = readPackageVersion(pkgJsonPath);
    return {
      available: true,
      version,
      api: {
        version,
        htmlToMarkdown: htmlToMarkdownFn,
        withMinimalPreset: withMinimalPresetFn,
      },
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      available: false,
      reason: `failed to load @mdream/js from MDREAM_BENCH_DIR: ${message}`,
    };
  }
}

function makeSkippedRow(
  spec: MarkdownFixtureSpec,
  extractor: MarkdownExtractorId,
  reason: string,
): MarkdownEvalRow {
  return {
    fixtureId: spec.id,
    fixtureTitle: spec.title,
    extractor,
    extractorLabel: EXTRACTOR_LABELS[extractor],
    status: "skipped",
    skipReason: reason,
    p50LatencyMs: 0,
    p95LatencyMs: 0,
  };
}

async function measureTimedIterations(
  iterations: number,
  runOnce: () => Promise<string> | string,
): Promise<{
  readonly output: string;
  readonly p50LatencyMs: number;
  readonly p95LatencyMs: number;
}> {
  const timings: number[] = [];
  let lastOutput = "";
  for (let i = 0; i < iterations; i += 1) {
    const t0 = performance.now();
    lastOutput = await runOnce();
    timings.push(Math.round((performance.now() - t0) * 100) / 100);
  }
  return {
    output: lastOutput,
    p50LatencyMs: computeEvalPercentile(timings, 0.5),
    p95LatencyMs: computeEvalPercentile(timings, 0.95),
  };
}

function buildExtractorAggregates(
  results: readonly MarkdownEvalRow[],
): readonly MarkdownExtractorAggregate[] {
  const aggregates: MarkdownExtractorAggregate[] = [];
  for (const extractor of ALL_EXTRACTORS) {
    const rows = results.filter((r) => r.extractor === extractor);
    const measured = rows.filter((r) => r.status === "measured" && r.evaluation !== undefined);
    const skipped = rows.length - measured.length;

    let sumScore = 0;
    let totalRequiredHits = 0;
    let totalRequired = 0;
    let totalBloatLeaks = 0;
    let totalShadowHits = 0;
    let totalShadow = 0;
    let totalIframeHits = 0;
    let totalIframe = 0;
    let sumTokens = 0;
    let sumReduction = 0;
    let sumP50 = 0;
    let sumP95 = 0;

    for (const row of measured) {
      const ev = row.evaluation;
      if (ev === undefined) {
        continue;
      }
      sumScore += ev.score;
      totalRequiredHits += ev.requiredHits;
      totalRequired += ev.requiredTotal;
      totalBloatLeaks += ev.bloatLeaks.length;
      totalShadowHits += ev.shadowHits;
      totalShadow += ev.shadowTotal;
      totalIframeHits += ev.iframeHits;
      totalIframe += ev.iframeTotal;
      sumTokens += ev.approxTokens;
      sumReduction += ev.tokenReductionPct;
      sumP50 += row.p50LatencyMs;
      sumP95 += row.p95LatencyMs;
    }

    const n = measured.length;
    aggregates.push({
      extractor,
      extractorLabel: EXTRACTOR_LABELS[extractor],
      measuredFixtures: n,
      skippedFixtures: skipped,
      avgFidelityScore: n > 0 ? Math.round((sumScore / n) * 1000) / 1000 : 0,
      totalRequiredHits,
      totalRequired,
      totalBloatLeaks,
      totalShadowHits,
      totalShadow,
      shadowCoveragePct:
        totalShadow > 0 ? Math.round((totalShadowHits / totalShadow) * 1000) / 10 : 0,
      totalIframeHits,
      totalIframe,
      iframeCoveragePct:
        totalIframe > 0 ? Math.round((totalIframeHits / totalIframe) * 1000) / 10 : 0,
      avgTokens: n > 0 ? Math.round(sumTokens / n) : 0,
      avgTokenReductionPct: n > 0 ? Math.round((sumReduction / n) * 10) / 10 : 0,
      avgP50LatencyMs: n > 0 ? Math.round((sumP50 / n) * 100) / 100 : 0,
      avgP95LatencyMs: n > 0 ? Math.round((sumP95 / n) * 100) / 100 : 0,
    });
  }
  return aggregates;
}

function formatLeakCount(count: number): string {
  return count === 1 ? "1 bloat leak" : `${count} bloat leaks`;
}

function buildRecommendation(
  aggregates: readonly MarkdownExtractorAggregate[],
  mdream: MdreamProbeResult,
  browserChannel: string | null,
): string {
  const pureDom = aggregates.find((a) => a.extractor === "oxi-pure-dom");
  const mdreamRaw = aggregates.find((a) => a.extractor === "mdream-minimal-raw-html");
  const mdreamClean = aggregates.find((a) => a.extractor === "mdream-minimal-clean-dom");
  const staticBase = aggregates.find((a) => a.extractor === "static-html-baseline");

  if (pureDom === undefined || pureDom.measuredFixtures === 0) {
    return `Live browser extraction skipped (browserChannel=${browserChannel ?? "unavailable"}); offline static baseline averaged ${((staticBase?.avgFidelityScore ?? 0) * 100).toFixed(1)}% fidelity with ${formatLeakCount(staticBase?.totalBloatLeaks ?? 0)}. Execute on a sandbox-capable host with MDREAM_BENCH_DIR set for full comparative numbers.`;
  }

  if (mdream.available && mdreamRaw !== undefined && mdreamRaw.measuredFixtures > 0) {
    const pureScorePct = (pureDom.avgFidelityScore * 100).toFixed(1);
    const mdreamRawPct = (mdreamRaw.avgFidelityScore * 100).toFixed(1);
    const mdreamCleanPct =
      mdreamClean !== undefined && mdreamClean.measuredFixtures > 0
        ? (mdreamClean.avgFidelityScore * 100).toFixed(1)
        : "n/a";

    if (
      pureDom.avgFidelityScore >= mdreamRaw.avgFidelityScore &&
      pureDom.totalBloatLeaks <= mdreamRaw.totalBloatLeaks
    ) {
      return `Keep zero-dependency pure-DOM getPageMarkdown as the default. Across ${pureDom.measuredFixtures} synthetic fixtures, pure-DOM achieved ${pureScorePct}% average fidelity (${pureDom.shadowCoveragePct}% Shadow DOM coverage, ${formatLeakCount(pureDom.totalBloatLeaks)}, avg ${pureDom.avgTokens} tokens, ${pureDom.avgP50LatencyMs}ms p50) versus @mdream/js@${mdream.version ?? "unknown"} minimal preset on raw HTML at ${mdreamRawPct}% (${mdreamRaw.shadowCoveragePct}% Shadow DOM coverage, ${formatLeakCount(mdreamRaw.totalBloatLeaks)}, avg ${mdreamRaw.avgTokens} tokens, ${mdreamRaw.avgP50LatencyMs}ms p50; on Shadow-pierced getCleanHTML: ${mdreamCleanPct}%). Adding @mdream/js does not improve live-DOM fidelity or bloat rejection enough to justify an extra dependency.`;
    }
    return `Evaluate optional @mdream/js@${mdream.version ?? "unknown"}: pure-DOM averaged ${pureScorePct}% (${formatLeakCount(pureDom.totalBloatLeaks)}) vs @mdream/js raw minimal preset ${mdreamRawPct}% (${formatLeakCount(mdreamRaw.totalBloatLeaks)}; clean-DOM ${mdreamCleanPct}%). Inspect missing phrases before adopting.`;
  }

  return `Pure-DOM getPageMarkdown averaged ${(pureDom.avgFidelityScore * 100).toFixed(1)}% fidelity (${pureDom.shadowCoveragePct}% Shadow DOM coverage, ${formatLeakCount(pureDom.totalBloatLeaks)}, avg ${pureDom.avgTokens} tokens, ${pureDom.avgP50LatencyMs}ms p50) vs static HTML baseline ${((staticBase?.avgFidelityScore ?? 0) * 100).toFixed(1)}% (${formatLeakCount(staticBase?.totalBloatLeaks ?? 0)}). Set MDREAM_BENCH_DIR to include direct @mdream/js measurements.`;
}

/**
 * Run the multi-page objective Markdown extraction benchmark comparing pure-DOM
 * `getPageMarkdown` against static HTML, `innerText`, and optional isolated `@mdream/js`.
 */
export async function runMarkdownEvaluation(
  options: RunMarkdownEvalOptions = {},
): Promise<MarkdownEvalReport> {
  const iterations = Math.max(1, options.iterations ?? 5);
  const selectedIds = options.fixtures;
  const specs =
    selectedIds !== undefined && selectedIds.length > 0
      ? MARKDOWN_EVAL_FIXTURES.filter((spec) => selectedIds.includes(spec.id))
      : MARKDOWN_EVAL_FIXTURES;

  const mdreamProbe = await loadOptionalMdream(options.mdreamDir);
  const browserProbe =
    options.skipBrowserProbe === true
      ? ({ available: false, reason: "browser probe skipped by caller" } as const)
      : await probeSandboxedBrowserAvailability();
  const browserChannel = browserProbe.available ? browserProbe.channel : null;
  const browserUnavailableReason = browserProbe.available ? undefined : browserProbe.reason;

  const results: MarkdownEvalRow[] = [];

  let server: FixtureServer | null = null;
  let browserHandle: Awaited<ReturnType<typeof launchIsolatedSandboxedBrowser>> | null = null;

  try {
    if (browserChannel !== null) {
      server = startFixtureServer();
      browserHandle = await launchIsolatedSandboxedBrowser({
        headless: true,
        autoDetectChannel: true,
      });
    }

    for (const spec of specs) {
      let rawHtml = spec.buildHtml();

      if (browserHandle !== null && server !== null) {
        const page = browserHandle.page;
        await page.goto(`${server.url}${spec.route}`);
        await waitForPageLoad(page, { networkIdleMs: 100 });
        rawHtml = await page.content();

        // 1. oxi-browser-use pure-DOM Shadow-piercing getPageMarkdown
        const pureTiming = await measureTimedIterations(
          iterations,
          async () => (await getPageMarkdown(page)).markdown,
        );
        results.push({
          fixtureId: spec.id,
          fixtureTitle: spec.title,
          extractor: "oxi-pure-dom",
          extractorLabel: EXTRACTOR_LABELS["oxi-pure-dom"],
          status: "measured",
          evaluation: evaluateMarkdownAgainstSpec(
            pureTiming.output,
            rawHtml,
            spec,
            pureTiming.p50LatencyMs,
          ),
          p50LatencyMs: pureTiming.p50LatencyMs,
          p95LatencyMs: pureTiming.p95LatencyMs,
        });

        // 2. Static HTML-string baseline
        const staticTiming = await measureTimedIterations(iterations, () =>
          extractStaticHtmlMarkdownBaseline(rawHtml),
        );
        results.push({
          fixtureId: spec.id,
          fixtureTitle: spec.title,
          extractor: "static-html-baseline",
          extractorLabel: EXTRACTOR_LABELS["static-html-baseline"],
          status: "measured",
          evaluation: evaluateMarkdownAgainstSpec(
            staticTiming.output,
            rawHtml,
            spec,
            staticTiming.p50LatencyMs,
          ),
          p50LatencyMs: staticTiming.p50LatencyMs,
          p95LatencyMs: staticTiming.p95LatencyMs,
        });

        // 3. playwright-core raw body.innerText() baseline
        const innerTextTiming = await measureTimedIterations(
          iterations,
          async () => await page.locator("body").innerText(),
        );
        results.push({
          fixtureId: spec.id,
          fixtureTitle: spec.title,
          extractor: "playwright-inner-text",
          extractorLabel: EXTRACTOR_LABELS["playwright-inner-text"],
          status: "measured",
          evaluation: evaluateMarkdownAgainstSpec(
            innerTextTiming.output,
            rawHtml,
            spec,
            innerTextTiming.p50LatencyMs,
          ),
          p50LatencyMs: innerTextTiming.p50LatencyMs,
          p95LatencyMs: innerTextTiming.p95LatencyMs,
        });

        // 4-6. Optional @mdream/js extractors from isolated MDREAM_BENCH_DIR
        if (mdreamProbe.available && mdreamProbe.api !== undefined) {
          const mdreamApi = mdreamProbe.api;
          const minimalOpts = mdreamApi.withMinimalPreset();

          const mdreamMinimalTiming = await measureTimedIterations(iterations, () =>
            mdreamApi.htmlToMarkdown(rawHtml, minimalOpts),
          );
          results.push({
            fixtureId: spec.id,
            fixtureTitle: spec.title,
            extractor: "mdream-minimal-raw-html",
            extractorLabel: EXTRACTOR_LABELS["mdream-minimal-raw-html"],
            status: "measured",
            evaluation: evaluateMarkdownAgainstSpec(
              mdreamMinimalTiming.output,
              rawHtml,
              spec,
              mdreamMinimalTiming.p50LatencyMs,
            ),
            p50LatencyMs: mdreamMinimalTiming.p50LatencyMs,
            p95LatencyMs: mdreamMinimalTiming.p95LatencyMs,
          });

          const mdreamDefaultTiming = await measureTimedIterations(iterations, () =>
            mdreamApi.htmlToMarkdown(rawHtml),
          );
          results.push({
            fixtureId: spec.id,
            fixtureTitle: spec.title,
            extractor: "mdream-default-raw-html",
            extractorLabel: EXTRACTOR_LABELS["mdream-default-raw-html"],
            status: "measured",
            evaluation: evaluateMarkdownAgainstSpec(
              mdreamDefaultTiming.output,
              rawHtml,
              spec,
              mdreamDefaultTiming.p50LatencyMs,
            ),
            p50LatencyMs: mdreamDefaultTiming.p50LatencyMs,
            p95LatencyMs: mdreamDefaultTiming.p95LatencyMs,
          });

          const mdreamCleanDomTiming = await measureTimedIterations(iterations, async () => {
            const cleanHtml = await getCleanHTML(page, { pierceShadowDom: true });
            return mdreamApi.htmlToMarkdown(cleanHtml, minimalOpts);
          });
          results.push({
            fixtureId: spec.id,
            fixtureTitle: spec.title,
            extractor: "mdream-minimal-clean-dom",
            extractorLabel: EXTRACTOR_LABELS["mdream-minimal-clean-dom"],
            status: "measured",
            evaluation: evaluateMarkdownAgainstSpec(
              mdreamCleanDomTiming.output,
              rawHtml,
              spec,
              mdreamCleanDomTiming.p50LatencyMs,
            ),
            p50LatencyMs: mdreamCleanDomTiming.p50LatencyMs,
            p95LatencyMs: mdreamCleanDomTiming.p95LatencyMs,
          });
        } else {
          const skipReason = mdreamProbe.reason ?? "external @mdream/js unavailable";
          results.push(makeSkippedRow(spec, "mdream-minimal-raw-html", skipReason));
          results.push(makeSkippedRow(spec, "mdream-default-raw-html", skipReason));
          results.push(makeSkippedRow(spec, "mdream-minimal-clean-dom", skipReason));
        }
      } else {
        const noBrowser =
          browserUnavailableReason ?? "no sandbox-capable Chromium channel available on this host";
        results.push(makeSkippedRow(spec, "oxi-pure-dom", noBrowser));

        const staticTiming = await measureTimedIterations(iterations, () =>
          extractStaticHtmlMarkdownBaseline(rawHtml),
        );
        results.push({
          fixtureId: spec.id,
          fixtureTitle: spec.title,
          extractor: "static-html-baseline",
          extractorLabel: EXTRACTOR_LABELS["static-html-baseline"],
          status: "measured",
          evaluation: evaluateMarkdownAgainstSpec(
            staticTiming.output,
            rawHtml,
            spec,
            staticTiming.p50LatencyMs,
          ),
          p50LatencyMs: staticTiming.p50LatencyMs,
          p95LatencyMs: staticTiming.p95LatencyMs,
        });

        results.push(makeSkippedRow(spec, "playwright-inner-text", noBrowser));

        if (mdreamProbe.available && mdreamProbe.api !== undefined) {
          const mdreamApi = mdreamProbe.api;
          const minimalOpts = mdreamApi.withMinimalPreset();
          const mdreamMinimalTiming = await measureTimedIterations(iterations, () =>
            mdreamApi.htmlToMarkdown(rawHtml, minimalOpts),
          );
          results.push({
            fixtureId: spec.id,
            fixtureTitle: spec.title,
            extractor: "mdream-minimal-raw-html",
            extractorLabel: EXTRACTOR_LABELS["mdream-minimal-raw-html"],
            status: "measured",
            evaluation: evaluateMarkdownAgainstSpec(
              mdreamMinimalTiming.output,
              rawHtml,
              spec,
              mdreamMinimalTiming.p50LatencyMs,
            ),
            p50LatencyMs: mdreamMinimalTiming.p50LatencyMs,
            p95LatencyMs: mdreamMinimalTiming.p95LatencyMs,
          });

          const mdreamDefaultTiming = await measureTimedIterations(iterations, () =>
            mdreamApi.htmlToMarkdown(rawHtml),
          );
          results.push({
            fixtureId: spec.id,
            fixtureTitle: spec.title,
            extractor: "mdream-default-raw-html",
            extractorLabel: EXTRACTOR_LABELS["mdream-default-raw-html"],
            status: "measured",
            evaluation: evaluateMarkdownAgainstSpec(
              mdreamDefaultTiming.output,
              rawHtml,
              spec,
              mdreamDefaultTiming.p50LatencyMs,
            ),
            p50LatencyMs: mdreamDefaultTiming.p50LatencyMs,
            p95LatencyMs: mdreamDefaultTiming.p95LatencyMs,
          });

          results.push(makeSkippedRow(spec, "mdream-minimal-clean-dom", noBrowser));
        } else {
          const skipReason = mdreamProbe.reason ?? "external @mdream/js unavailable";
          results.push(makeSkippedRow(spec, "mdream-minimal-raw-html", skipReason));
          results.push(makeSkippedRow(spec, "mdream-default-raw-html", skipReason));
          results.push(makeSkippedRow(spec, "mdream-minimal-clean-dom", skipReason));
        }
      }
    }
  } finally {
    if (browserHandle !== null) {
      await browserHandle.close();
    }
    server?.close();
  }

  const aggregates = buildExtractorAggregates(results);
  const recommendation = buildRecommendation(aggregates, mdreamProbe, browserChannel);

  return {
    suite: "oxi-browser-use-markdown-eval",
    generatedAt: new Date().toISOString(),
    sandboxEnforced: true,
    browserChannel,
    iterations,
    mdreamAvailable: mdreamProbe.available,
    mdreamVersion: mdreamProbe.version ?? null,
    ...(mdreamProbe.reason !== undefined ? { mdreamUnavailableReason: mdreamProbe.reason } : {}),
    fixtures: specs.map((spec) => ({
      id: spec.id,
      title: spec.title,
      route: spec.route,
      requiredCount: spec.requiredPhrases.length,
      shadowCount: spec.shadowPhrases.length,
      iframeCount: spec.iframePhrases.length,
      forbiddenBloatCount: spec.forbiddenBloat.length,
    })),
    results,
    aggregates,
    recommendation,
  };
}

/**
 * Render a `MarkdownEvalReport` as a GitHub-Flavored Markdown report.
 */
export function formatMarkdownEvalReport(report: MarkdownEvalReport): string {
  const lines: string[] = [
    "# Pure-DOM vs `@mdream/js` Markdown Extraction Evaluation",
    "",
    `- **Generated:** ${report.generatedAt}`,
    `- **Chromium Sandbox Enforced:** \`${report.sandboxEnforced}\``,
    `- **Browser Channel:** \`${report.browserChannel ?? "unavailable"}\``,
    `- **Iterations per Extractor/Fixture:** ${report.iterations}`,
    `- **External \`@mdream/js\`:** ${report.mdreamAvailable ? `\`@mdream/js@${report.mdreamVersion ?? "unknown"}\` (isolated \`MDREAM_BENCH_DIR\`)` : `skipped (${report.mdreamUnavailableReason ?? "unavailable"})`}`,
    "",
    "## Extractor Summary (Averaged Across Fixtures)",
    "",
    "| Extractor | Measured | Avg Fidelity | Required Hits | Shadow DOM | Iframe | Bloat Leaks | Avg Tokens | Avg Reduction | Avg p50 (ms) | Avg p95 (ms) |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  ];

  for (const agg of report.aggregates) {
    if (agg.measuredFixtures === 0) {
      lines.push(
        `| ${agg.extractorLabel} | 0/${agg.skippedFixtures} skipped | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |`,
      );
      continue;
    }
    const shadowCell =
      agg.totalShadow > 0
        ? `${agg.totalShadowHits}/${agg.totalShadow} (${agg.shadowCoveragePct}%)`
        : "n/a";
    const iframeCell =
      agg.totalIframe > 0
        ? `${agg.totalIframeHits}/${agg.totalIframe} (${agg.iframeCoveragePct}%)`
        : "n/a";
    lines.push(
      `| ${agg.extractorLabel} | ${agg.measuredFixtures}/${agg.measuredFixtures + agg.skippedFixtures} | ${(agg.avgFidelityScore * 100).toFixed(1)}% | ${agg.totalRequiredHits}/${agg.totalRequired} | ${shadowCell} | ${iframeCell} | ${agg.totalBloatLeaks} | ${agg.avgTokens} | ${agg.avgTokenReductionPct}% | ${agg.avgP50LatencyMs} | ${agg.avgP95LatencyMs} |`,
    );
  }

  lines.push(
    "",
    "## Per-Fixture Breakdown",
    "",
    "| Fixture | Extractor | Status | Fidelity | Required Hits | Shadow DOM | Iframe | Bloat Leaks | Tokens | Reduction | p50 (ms) | p95 (ms) |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  );

  for (const row of report.results) {
    if (row.status === "skipped" || row.evaluation === undefined) {
      lines.push(
        `| ${row.fixtureId} | ${row.extractor} | skipped (${(row.skipReason ?? "").replaceAll("|", "\\|")}) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |`,
      );
      continue;
    }
    const ev = row.evaluation;
    const shadowCell =
      ev.shadowTotal > 0 ? `${ev.shadowHits}/${ev.shadowTotal} (${ev.shadowCoveragePct}%)` : "n/a";
    const iframeCell =
      ev.iframeTotal > 0 ? `${ev.iframeHits}/${ev.iframeTotal} (${ev.iframeCoveragePct}%)` : "n/a";
    lines.push(
      `| ${row.fixtureId} | ${row.extractor} | measured | ${(ev.score * 100).toFixed(1)}% | ${ev.requiredHits}/${ev.requiredTotal} | ${shadowCell} | ${iframeCell} | ${ev.bloatLeaks.length} | ${ev.approxTokens} | ${ev.tokenReductionPct}% | ${row.p50LatencyMs} | ${row.p95LatencyMs} |`,
    );
  }

  lines.push("", `**Recommendation:** ${report.recommendation}`);
  return lines.join("\n");
}

function readFlag(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) {
    return undefined;
  }
  return args[idx + 1];
}

function parseFixtureIds(raw: string | undefined): readonly MarkdownFixtureId[] | undefined {
  if (raw === undefined || raw.trim().length === 0) {
    return undefined;
  }
  const allowed = new Set<string>(MARKDOWN_EVAL_FIXTURES.map((f) => f.id));
  const selected = raw
    .split(",")
    .map((item) => item.trim())
    .filter((item): item is MarkdownFixtureId => allowed.has(item));
  return selected.length > 0 ? selected : undefined;
}

async function runCli(): Promise<void> {
  const args = process.argv.slice(2);
  const jsonOnly = args.includes("--json");
  const markdownOnly = args.includes("--markdown");
  const outJson = readFlag(args, "--out-json");
  const outMd = readFlag(args, "--out-md");
  const iterRaw = readFlag(args, "--iterations");
  const iterations = iterRaw !== undefined ? Math.max(1, Number.parseInt(iterRaw, 10) || 5) : 5;
  const fixtures = parseFixtureIds(readFlag(args, "--fixtures"));

  const report = await runMarkdownEvaluation({
    iterations,
    ...(fixtures !== undefined ? { fixtures } : {}),
  });

  const markdown = formatMarkdownEvalReport(report);

  if (outJson !== undefined) {
    mkdirSync(dirname(outJson), { recursive: true });
    writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);
  }
  if (outMd !== undefined) {
    mkdirSync(dirname(outMd), { recursive: true });
    writeFileSync(outMd, `${markdown}\n`);
  }

  if (jsonOnly) {
    console.log(JSON.stringify(report, null, 2));
  } else if (markdownOnly) {
    console.log(markdown);
  } else {
    console.log(markdown);
    console.log("\n--- JSON SUMMARY ---");
    console.log(JSON.stringify(report, null, 2));
  }
}

if (import.meta.main) {
  runCli().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`markdown-eval failed: ${message}\n`);
    process.exit(1);
  });
}
