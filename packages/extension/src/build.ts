import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ICON_SIZES, renderIcon } from "./icons.ts";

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

for (const file of [
  "manifest.json",
  "managed_schema.json",
  "popup.html",
  "popup.css",
  "_locales",
]) {
  cpSync(join(pkgRoot, file), join(distDir, file), { recursive: true });
}

mkdirSync(join(distDir, "icons"));
for (const size of ICON_SIZES) {
  writeFileSync(join(distDir, `icons/icon-${size}.png`), renderIcon(size));
}
