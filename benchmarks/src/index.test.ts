import { describe, expect, test } from "bun:test";
import { BENCHMARK_SCENARIOS } from "./index.ts";

describe("benchmark suite manifest", () => {
  test("covers core fidelity, cleanup, reconnect, and markdown evaluation scenarios", () => {
    expect(BENCHMARK_SCENARIOS.length).toBeGreaterThanOrEqual(6);
    expect(BENCHMARK_SCENARIOS).toContain("high-dpr-scroll-and-clipping-screenshot");
    expect(BENCHMARK_SCENARIOS).toContain("parallel-multi-session-cleanup");
    expect(BENCHMARK_SCENARIOS).toContain("markdown-extraction-pure-dom-vs-mdream");
  });
});
