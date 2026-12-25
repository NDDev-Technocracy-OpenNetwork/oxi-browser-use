export interface BenchmarkScenarioMetric {
  readonly scenario: string;
  readonly tool: "oxi-browser-use" | "playwriter" | "playwright-core";
  readonly taskSucceeded: boolean;
  readonly screenshotFidelityPass: boolean;
  readonly viewportDprMismatch: boolean;
  readonly snapshotTokensApprox: number;
  readonly latencyMs: number;
  readonly peakRssMiB: number;
  readonly survivingOwnedTabs: number;
  readonly reconnectRecovered: boolean;
}

export const BENCHMARK_SCENARIOS = [
  "synthetic-form-and-validation",
  "high-dpr-scroll-and-clipping-screenshot",
  "shadow-dom-and-oopif-snapshot-fidelity",
  "parallel-multi-session-cleanup",
  "disconnect-reconnect-and-offline-doctor",
  "markdown-extraction-pure-dom-vs-mdream",
] as const;

if (import.meta.main) {
  console.log(
    JSON.stringify(
      {
        suite: "oxi-browser-use-benchmarks",
        scenarios: BENCHMARK_SCENARIOS,
        status: "scaffold-ready",
      },
      null,
      2,
    ),
  );
}
