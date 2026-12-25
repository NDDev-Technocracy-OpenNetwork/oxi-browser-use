import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildMinimalExecutorEnv, resolveContainedArtifactPath } from "./security.ts";

describe("executor security boundary", () => {
  test("rejects artifact path traversal outside session directory", () => {
    const dir = mkdtempSync(join(tmpdir(), "oxi-bu-exec-"));
    try {
      const ok = resolveContainedArtifactPath(dir, "shots/page.png");
      expect(ok.endsWith("/shots/page.png")).toBe(true);
      expect(() => resolveContainedArtifactPath(dir, "../escape.txt")).toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("scrubs host environment variables to minimal allowlist", () => {
    const env = buildMinimalExecutorEnv("/tmp/session-artifacts");
    expect(env.NO_COLOR).toBe("1");
    expect(env.TMPDIR).toBe("/tmp/session-artifacts");
    expect(Object.keys(env).toSorted()).toEqual([
      "BUN_RUNTIME_TRANSPILER_CACHE_PATH",
      "NO_COLOR",
      "TEMP",
      "TMP",
      "TMPDIR",
    ]);
  });
});
