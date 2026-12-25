// SPDX-License-Identifier: Apache-2.0

import { describe, expect, test } from "bun:test";
import { assertSandboxedChromiumLaunch } from "../../packages/executor/src/index.ts";
import {
  BENCHMARK_SCENARIOS,
  type BenchmarkScenarioId,
  type BenchmarkScenarioMetric,
  type BenchmarkToolAdapter,
  buildDocsMarkdownFixtureHtml,
  computePercentile,
  evaluateMarkdownAgainstSpec,
  evaluateMarkdownFidelity,
  extractStaticHtmlMarkdownBaseline,
  formatBenchmarkMarkdownReport,
  formatMarkdownEvalReport,
  loadOptionalMdream,
  MARKDOWN_EVAL_FIXTURES,
  PlaywriterAdapter,
  runBenchmarkSuite,
  runMarkdownEvaluation,
  startFixtureServer,
} from "./index.ts";
import { buildDirectCdpChromeBaseArgs } from "./runner.ts";

describe("benchmark suite manifest & synthetic fixture server", () => {
  test("covers core fidelity, cleanup, reconnect, and markdown evaluation scenarios", () => {
    expect(BENCHMARK_SCENARIOS.length).toBeGreaterThanOrEqual(6);
    expect(BENCHMARK_SCENARIOS).toContain("high-dpr-scroll-and-clipping-screenshot");
    expect(BENCHMARK_SCENARIOS).toContain("parallel-multi-session-cleanup");
    expect(BENCHMARK_SCENARIOS).toContain("markdown-extraction-pure-dom-vs-mdream");
  });

  test("serves all local 127.0.0.1:0 synthetic fixture routes cleanly", async () => {
    const server = startFixtureServer();
    try {
      expect(server.url.startsWith("http://127.0.0.1:")).toBe(true);
      expect(server.port).toBeGreaterThan(0);

      const routes = [
        "/form",
        "/dashboard",
        "/dashboard-strict-csp",
        "/shadow-iframe",
        "/iframe-child",
        "/mutations",
        "/docs-markdown",
        "/dashboard-markdown",
        "/product-shadow-iframe",
        "/product-iframe-warranty",
        "/parallel-tab?id=7",
        "/react-devtools",
        "/react-devtools.js",
        "/download-sample",
      ];

      for (const route of routes) {
        const res = await fetch(`${server.url}${route}`);
        expect(res.status).toBe(200);
        const body = await res.text();
        expect(body.length).toBeGreaterThan(20);
      }

      const strictRes = await fetch(`${server.url}/dashboard-strict-csp`);
      expect(strictRes.headers.get("content-security-policy")).toContain("style-src 'none'");
    } finally {
      server.close();
    }
  });

  test("evaluates markdown fidelity objectively and highlights static HTML Shadow DOM / CSS blind spots", () => {
    const rawHtml = buildDocsMarkdownFixtureHtml();
    const staticMd = extractStaticHtmlMarkdownBaseline(rawHtml);
    const staticEval = evaluateMarkdownFidelity(staticMd, rawHtml, 0.5);

    // Static HTML string parsers cannot execute Shadow DOM scripts or compute CSS display:none.
    expect(staticEval.shadowDomCaptured).toBe(false);
    expect(staticEval.bloatLeaks).toContain("HIDDEN_PROMO_DISCOUNT_99");
    expect(staticEval.score).toBeLessThan(0.95);
    expect(staticEval.rawHtmlChars).toBeGreaterThan(4000);
  });

  test("evaluates all three multi-page markdown fixtures against static HTML baseline", () => {
    expect(MARKDOWN_EVAL_FIXTURES).toHaveLength(3);
    for (const spec of MARKDOWN_EVAL_FIXTURES) {
      const html = spec.buildHtml();
      const staticMd = extractStaticHtmlMarkdownBaseline(html);
      const result = evaluateMarkdownAgainstSpec(staticMd, html, spec, 0.4);
      expect(result.fixtureId).toBe(spec.id);
      expect(result.rawHtmlChars).toBeGreaterThan(2500);
      expect(result.bloatLeaks.length).toBeGreaterThanOrEqual(1);
      if (spec.shadowPhrases.length > 0) {
        expect(result.shadowDomCaptured).toBe(false);
      }
    }
  });

  test("computes accurate p50/p95 percentiles", () => {
    expect(computePercentile([10, 20, 30, 40, 100], 0.5)).toBe(30);
    expect(computePercentile([10, 20, 30, 40, 100], 0.95)).toBe(88);
    expect(computePercentile([], 0.5)).toBe(0);
  });

  test("builds and validates loopback-only direct CDP Chrome args with explicit opt-in", () => {
    const defaultArgs = buildDirectCdpChromeBaseArgs();
    expect(defaultArgs).toContain("--remote-debugging-port=0");
    expect(defaultArgs).toContain("--remote-debugging-address=127.0.0.1");
    expect(defaultArgs.some((arg) => arg.startsWith("--user-data-dir"))).toBe(false);
    expect(defaultArgs).not.toContain("--no-sandbox");

    const sizedArgs = buildDirectCdpChromeBaseArgs({
      viewport: { width: 800, height: 600 },
      deviceScaleFactor: 2,
    });
    expect(sizedArgs).toContain("--window-size=800,600");
    expect(sizedArgs).toContain("--force-device-scale-factor=2");

    // Same args remain fail-closed when allowLoopbackRemoteDebugging is omitted.
    expect(() =>
      assertSandboxedChromiumLaunch({ chromiumSandbox: true, args: defaultArgs }),
    ).toThrow(/forbidden Chromium argument/);
  });

  test("auto-skips unavailable external playwriter cleanly without faking results", async () => {
    const adapter = new PlaywriterAdapter({ benchDir: "" });
    const avail = await adapter.isAvailable();
    expect(avail.available).toBe(false);
    expect(avail.reason).toBeDefined();

    const missingDirAdapter = new PlaywriterAdapter({ benchDir: "/nonexistent/playwriter-dir" });
    const missingAvail = await missingDirAdapter.isAvailable();
    expect(missingAvail.available).toBe(false);
    expect(missingAvail.reason).toContain("not found");

    const metric = await adapter.runScenario("synthetic-form-and-validation", {
      fixtureUrl: "http://127.0.0.1:0",
      iterations: 1,
      browserChannel: null,
    });
    expect(metric.status).toBe("skipped");
    expect(metric.taskSucceeded).toBe(false);
    expect(metric.skipReason).toBeDefined();
  });

  test("auto-skips unavailable external @mdream/js cleanly and renders markdown-eval reports", async () => {
    const probe = await loadOptionalMdream("");
    expect(probe.available).toBe(false);
    expect(probe.reason).toContain("MDREAM_BENCH_DIR");

    const missingProbe = await loadOptionalMdream("/nonexistent/mdream-dir");
    expect(missingProbe.available).toBe(false);
    expect(missingProbe.reason).toContain("not found");

    const evalReport = await runMarkdownEvaluation({
      iterations: 2,
      mdreamDir: "",
      skipBrowserProbe: true,
    });
    expect(evalReport.sandboxEnforced).toBe(true);
    expect(evalReport.mdreamAvailable).toBe(false);
    expect(evalReport.fixtures).toHaveLength(3);
    expect(
      evalReport.results.some(
        (r) => r.extractor === "static-html-baseline" && r.status === "measured",
      ),
    ).toBe(true);
    expect(
      evalReport.results.some(
        (r) => r.extractor === "mdream-minimal-raw-html" && r.status === "skipped",
      ),
    ).toBe(true);

    const rendered = formatMarkdownEvalReport(evalReport);
    expect(rendered).toContain("# Pure-DOM vs `@mdream/js` Markdown Extraction Evaluation");
    expect(rendered).toContain("## Extractor Summary");
    expect(rendered).toContain("## Per-Fixture Breakdown");
    expect(rendered).toContain("skipped");
  });

  test("runs comparative adapters and renders structured JSON + Markdown reports", async () => {
    const stubAdapter: BenchmarkToolAdapter = {
      tool: "oxi-browser-use",
      async isAvailable() {
        return { available: true, version: "0.1.0" };
      },
      async runScenario(scenario: BenchmarkScenarioId): Promise<BenchmarkScenarioMetric> {
        return {
          scenario,
          tool: "oxi-browser-use",
          status: "passed",
          taskSucceeded: true,
          screenshotFidelityPass: true,
          viewportDprMismatch: false,
          clippedBadgeCount: 0,
          scrollOffsetPreserved: true,
          snapshotTokensApprox: 240,
          snapshotFidelityScore: 1,
          actionErrors: 0,
          actionTotal: 4,
          actionErrorRate: 0,
          latencyMs: 42,
          p50LatencyMs: 42,
          p95LatencyMs: 48,
          peakRssMiB: 96.5,
          survivingOwnedTabs: 0,
          reconnectRecovered: true,
        };
      },
    };

    const report = await runBenchmarkSuite({
      scenarios: ["synthetic-form-and-validation", "high-dpr-scroll-and-clipping-screenshot"],
      adapters: [stubAdapter, new PlaywriterAdapter({ benchDir: "" })],
      skipBrowserProbe: true,
      mdreamDir: "",
    });

    expect(report.sandboxEnforced).toBe(true);
    expect(report.results).toHaveLength(4);
    expect(report.aggregates[0]?.taskSuccessRate).toBe(1);
    expect(report.aggregates[1]?.skipped).toBe(2);

    const md = formatBenchmarkMarkdownReport(report);
    expect(md).toContain("# Oxi Browser Use Comparative Benchmark Report");
    expect(md).toContain("## Tool Summary");
    expect(md).toContain("## Scenario Breakdown");
    expect(md).toContain("## Markdown Extraction Evaluation");
    expect(md).toContain("skipped");
  });
});
