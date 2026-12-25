import { realpathSync } from "node:fs";
import { relative, resolve } from "node:path";

export function resolveContainedArtifactPath(artifactRoot: string, userRelPath: string): string {
  const realRoot = realpathSync(artifactRoot);
  const candidate = resolve(realRoot, userRelPath);
  const rel = relative(realRoot, candidate);
  if (rel.startsWith("..") || rel === ".." || resolve(realRoot, rel) !== candidate) {
    throw new Error("artifact path escapes session boundary");
  }
  return candidate;
}

export function buildMinimalExecutorEnv(artifactsDir: string): Record<string, string> {
  return {
    NO_COLOR: "1",
    TMPDIR: artifactsDir,
    TEMP: artifactsDir,
    TMP: artifactsDir,
    BUN_RUNTIME_TRANSPILER_CACHE_PATH: "0",
  };
}
