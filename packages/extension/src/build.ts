import { cpSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";

const pkgRoot = join(import.meta.dir, "..");
const distDir = join(pkgRoot, "dist");

rmSync(distDir, { recursive: true, force: true });
mkdirSync(distDir, { recursive: true });

const result = await Bun.build({
  entrypoints: [join(pkgRoot, "src/background.ts"), join(pkgRoot, "src/popup.ts")],
  outdir: distDir,
  target: "browser",
  format: "esm",
  minify: false,
});

if (!result.success) {
  for (const log of result.logs) {
    console.error(log);
  }
  process.exit(1);
}

cpSync(join(pkgRoot, "manifest.json"), join(distDir, "manifest.json"));
cpSync(join(pkgRoot, "managed_schema.json"), join(distDir, "managed_schema.json"));
cpSync(join(pkgRoot, "_locales"), join(distDir, "_locales"), { recursive: true });
