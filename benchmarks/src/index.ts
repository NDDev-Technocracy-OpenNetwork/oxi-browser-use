// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  BENCHMARK_SCENARIOS,
  type BenchmarkScenarioId,
  type BenchmarkToolId,
  formatBenchmarkMarkdownReport,
  runBenchmarkSuite,
} from "./runner.ts";

export {
  buildDashboardMarkdownFixtureHtml,
  buildDocsMarkdownFixtureHtml,
  buildProductIframeWarrantyHtml,
  buildProductShadowIframeFixtureHtml,
  DASHBOARD_MARKDOWN_FORBIDDEN_BLOAT,
  DASHBOARD_MARKDOWN_REQUIRED_PHRASES,
  DOCS_MARKDOWN_FORBIDDEN_BLOAT,
  DOCS_MARKDOWN_REQUIRED_PHRASES,
  DOCS_MARKDOWN_SHADOW_PHRASES,
  evaluateMarkdownAgainstSpec,
  evaluateMarkdownFidelity,
  extractStaticHtmlMarkdownBaseline,
  type FixtureServer,
  MARKDOWN_EVAL_FIXTURES,
  type MarkdownFidelityEvaluation,
  type MarkdownFixtureId,
  type MarkdownFixtureSpec,
  type MarkdownSpecEvaluation,
  PRODUCT_MARKDOWN_FORBIDDEN_BLOAT,
  PRODUCT_MARKDOWN_IFRAME_PHRASES,
  PRODUCT_MARKDOWN_REQUIRED_PHRASES,
  PRODUCT_MARKDOWN_SHADOW_PHRASES,
  startFixtureServer,
} from "./fixtures.ts";
export {
  formatMarkdownEvalReport,
  loadOptionalMdream,
  type MarkdownEvalReport,
  type MarkdownEvalRow,
  type MarkdownExtractorAggregate,
  type MarkdownExtractorId,
  type MdreamProbeResult,
  type MdreamRuntimeApi,
  type RunMarkdownEvalOptions,
  runMarkdownEvaluation,
} from "./markdown-eval.ts";
export {
  BENCHMARK_SCENARIOS,
  type BenchmarkOutcomeStatus,
  type BenchmarkReport,
  type BenchmarkRunContext,
  type BenchmarkScenarioId,
  type BenchmarkScenarioMetric,
  type BenchmarkToolAdapter,
  type BenchmarkToolId,
  computePercentile,
  formatBenchmarkMarkdownReport,
  type MarkdownComparisonSummary,
  OxiBrowserUseAdapter,
  PlaywrightCoreAdapter,
  PlaywriterAdapter,
  type PlaywriterAdapterOptions,
  type RunBenchmarksOptions,
  runBenchmarkSuite,
  type ToolAggregateSummary,
} from "./runner.ts";

function readFlag(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) {
    return undefined;
  }
  return args[idx + 1];
}

function parseScenarios(raw: string | undefined): readonly BenchmarkScenarioId[] | undefined {
  if (raw === undefined || raw.trim().length === 0) {
    return undefined;
  }
  const allowed = new Set<string>(BENCHMARK_SCENARIOS);
  const selected = raw
    .split(",")
    .map((item) => item.trim())
    .filter((item): item is BenchmarkScenarioId => allowed.has(item));
  return selected.length > 0 ? selected : undefined;
}

function parseTools(raw: string | undefined): readonly BenchmarkToolId[] | undefined {
  if (raw === undefined || raw.trim().length === 0) {
    return undefined;
  }
  const allowed = new Set<BenchmarkToolId>(["oxi-browser-use", "playwright-core", "playwriter"]);
  const selected = raw
    .split(",")
    .map((item) => item.trim())
    .filter((item): item is BenchmarkToolId => allowed.has(item as BenchmarkToolId));
  return selected.length > 0 ? selected : undefined;
}

async function runCli(): Promise<void> {
  const args = process.argv.slice(2);
  const jsonOnly = args.includes("--json");
  const markdownOnly = args.includes("--markdown");
  const outJson = readFlag(args, "--out-json");
  const outMd = readFlag(args, "--out-md");
  const iterRaw = readFlag(args, "--iterations");
  const iterations = iterRaw !== undefined ? Math.max(1, Number.parseInt(iterRaw, 10) || 1) : 1;
  const scenarios = parseScenarios(readFlag(args, "--scenarios"));
  const tools = parseTools(readFlag(args, "--tools"));

  const report = await runBenchmarkSuite({
    iterations,
    ...(scenarios !== undefined ? { scenarios } : {}),
    ...(tools !== undefined ? { tools } : {}),
  });

  const markdown = formatBenchmarkMarkdownReport(report);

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
    process.stderr.write(`benchmark runner failed: ${message}\n`);
    process.exit(1);
  });
}
