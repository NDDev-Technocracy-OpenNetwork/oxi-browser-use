// SPDX-License-Identifier: Apache-2.0

import { describe, expect, test } from "bun:test";
import {
  BENCHMARK_SCENARIOS,
  type BenchmarkScenarioId,
  type BenchmarkScenarioMetric,
  type BenchmarkToolAdapter,
  buildDocsMarkdownFixtureHtml,
  computePercentile,
  evaluateMarkdownFidelity,
  extractStaticHtmlMarkdownBaseline,
  formatBenchmarkMarkdownReport,
  PlaywriterAdapter,
  runBenchmarkSuite,
  startFixtureServer,
} from "./index.ts";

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

  test("computes accurate p50/p95 percentiles", () => {
    expect(computePercentile([10, 20, 30, 40, 100], 0.5)).toBe(30);
    expect(computePercentile([10, 20, 30, 40, 100], 0.95)).toBe(88);
    expect(computePercentile([], 0.5)).toBe(0);
  });

  test("auto-skips unavailable external playwriter cleanly without faking results", async () => {
    const adapter = new PlaywriterAdapter();
    const avail = await adapter.isAvailable();
    expect(avail.available).toBe(false);
    expect(avail.reason).toBeDefined();

    const metric = await adapter.runScenario("synthetic-form-and-validation", {
      fixtureUrl: "http://127.0.0.1:0",
      iterations: 1,
      browserChannel: null,
    });
    expect(metric.status).toBe("skipped");
    expect(metric.taskSucceeded).toBe(false);
    expect(metric.skipReason).toBeDefined();
  });

  test("runs comparative adapters and renders structured JSON + Markdown reports", async () => {
    const stubAdapter: BenchmarkToolAdapter = {
      tool: "oxi-browser-use",
      async isAvailable() {
        return { available: true };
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
      adapters: [stubAdapter, new PlaywriterAdapter()],
      skipBrowserProbe: true,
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
