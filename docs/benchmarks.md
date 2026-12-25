# Comparative Benchmarks & Markdown Extraction Evaluation

This document publishes reproducible, evidence-backed measurements comparing:

1. **Three-way browser automation comparison:**
   - **`oxi-browser-use@0.1.0`** (`@oxi-browser-use/executor` over CDP)
   - **`playwright-core@1.66.1`** (stock Playwright baseline without agent overlays, frame stitching, or Markdown serialization)
   - **`playwriter@0.17.0`** (upstream external comparator installed exclusively into an isolated temporary directory during benchmark runs — never added to `package.json` or `bun.lock`)
2. **Objective Markdown extraction evaluation (`getPageMarkdown` vs `@mdream/js@2.3.0`):**
   - Evaluates `oxi-browser-use`'s zero-dependency, live Shadow-piercing pure-DOM `getPageMarkdown` against static HTML-string parsing, `body.innerText()`, Mozilla Readability (`playwriter`), and `@mdream/js@2.3.0` (loaded strictly from an isolated temporary directory) across three realistic multi-section synthetic pages.

All benchmarks enforce **`chromiumSandbox: true`** (forbidding `--no-sandbox` and all sandbox-weakening flags), use isolated temporary browser profiles (never touching any user Chrome profile), serve deterministic synthetic fixtures strictly on loopback **`127.0.0.1:0`** via `Bun.serve`, and opt out of upstream telemetry (`PLAYWRITER_TELEMETRY=0`, `DO_NOT_TRACK=1`).

## Test Environment

| Property | Measured Value |
| --- | --- |
| **Date (UTC)** | `2026-12-25` |
| **Operating System / Kernel** | Linux `7.0.0-48-generic` (`x86_64`) |
| **Compute / Memory** | 12 logical CPU cores, 30 GiB RAM |
| **JavaScript Runtime** | Bun `1.5.0` |
| **Browser Binary & Channel** | `Google Chrome 161.0.8219.4 beta` (`chrome-beta`) |
| **Chromium Sandbox** | `chromiumSandbox: true` strictly enforced |
| **Fixture Server** | Local loopback `127.0.0.1:0` (`benchmarks/src/fixtures.ts`) |
| **Comparators** | `oxi-browser-use@0.1.0`, `playwright-core@1.66.1`, `playwriter@0.17.0` (isolated temp install), `@mdream/js@2.3.0` (isolated temp install) |

## Methodology

### Three-Way Comparative Scenarios (`benchmarks/src/runner.ts`)

Each tool executes 6 scenarios for **3 iterations** per scenario, launching a fresh sandboxed isolated Chromium instance per iteration so timings reflect end-to-end isolated lifecycle latency (launch, page load, interactions, verification, and teardown):

1. **`synthetic-form-and-validation` (`/form`):** Multi-step onboarding wizard with deliberate validation error trigger (`Full Name is required`), form fill via snapshot-discovered locators/refs, checkbox toggle, step progression, and receipt confirmation (`OXI-ORDER-2026-8841`).
2. **`high-dpr-scroll-and-clipping-screenshot` (`/dashboard`, `/dashboard-strict-csp`):** Viewport `800x600` at **`deviceScaleFactor: 2`** scrolled to `scrollY = 180`, verifying:
   - Exact device-pixel PNG dimensions (`1600x1200` via IHDR parsing).
   - Scroll offset preservation (`180 -> 180`).
   - Zero viewport-cropped badges and omission of elements fully clipped outside `overflow: hidden` ancestors (`Fully Clipped Off Card`).
   - Strict CSP compatibility under `Content-Security-Policy: default-src 'self'; style-src 'none'; style-src-attr 'none';` with zero `securitypolicyviolation` events.
3. **`shadow-dom-and-oopif-snapshot-fidelity` (`/shadow-iframe`, `/mutations`):** Tests discovery and clicking across open Shadow DOM (`Apply Shadow Filter`), nested Shadow DOM (`Approve Nested`), and an embedded child `<iframe>` (`Confirm Invoice`), plus unchanged (`No changes`) and mutated smart diffing on `/mutations`.
4. **`parallel-multi-session-cleanup` (`/parallel-tab`):** Launches 3 concurrent isolated browser sessions × 2 tabs each (6 total tabs), interacts with every tab concurrently, closes all owned tabs, and verifies `survivingOwnedTabs === 0`.
5. **`disconnect-reconnect-and-offline-doctor` (`/mutations`):** Captures a snapshot, forces a CDP disconnect/reset, triggers a DOM mutation (`#btn-toast`), and verifies transparent recovery and observation of `Toast notification #1`.
6. **`markdown-extraction-pure-dom-vs-mdream` (`/docs-markdown`):** Extracts content from the documentation fixture and scores semantic recall, Shadow DOM coverage, bloat leakage, token count, and extraction latency.

### Objective Markdown Scoring (`benchmarks/src/markdown-eval.ts`)

Every extractor is scored against ground-truth per-fixture checklists over **10 warm iterations** on three realistic synthetic pages:

- **`docs-complex` (`/docs-markdown`):** Technical architecture reference with headings, nested GFM tables, pipe-escaped cells (`a | b`), fenced Rust and TypeScript code blocks, task checkboxes (`[x]` / `[ ]`), an open Shadow DOM callout with `<slot>` projection, plus 45-link nav, cookie banner, CSS-hidden modal, `<script>`, and footer bloat.
- **`dashboard-heavy-bloat` (`/dashboard-markdown`):** Operational dashboard surrounded by 50 top-nav links, 35 sidebar links, 24 footer links, cookie consent aside, inline `<svg>`/`<script>`, `aria-hidden="true"` decorative sparkline, `visibility: hidden` stale banner, and an in-`<main>` stylesheet-hidden modal (`.promo-hidden { display: none }`).
- **`product-shadow-iframe` (`/product-shadow-iframe` + `/product-iframe-warranty`):** Product page with two-level nested open Shadow DOM components (spec table, `<slot>` projected guarantee, Shadow-internal `.shadow-hidden { display: none }` promo banner, nested security review), task checkboxes, light-DOM nav/cookie/footer bloat, and a nested child `<iframe>` warranty addendum.

**Fidelity formula:**

```text
score = 0.75 * (requiredHits / requiredTotal) + 0.25 * (1 - bloatLeaks / forbiddenBloatTotal)
```

Bloat-leak detection normalizes Markdown underscore escapes (`\_` -> `_`) so converters that escape underscores cannot silently evade leak checks. Approximate tokens are estimated consistently as `ceil(chars / 4)`. Child `<iframe>` phrases are tracked in a dedicated column (`Iframe`) to keep cross-document frame limitations explicit.

## Three-Way Comparative Results

Measured from `bun run benchmarks/src/index.ts --iterations 3 --markdown` (`2026-12-25T01:57:37Z`):

### Tool Summary

| Tool | Status | Success Rate | Visual Fidelity | Avg Tokens | Action Error Rate | p50 (ms) | p95 (ms) | Peak RSS (MiB) | Surviving Tabs | Reconnect |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `oxi-browser-use@0.1.0` | **6P/0F/0S** | **100.0%** | **100.0%** | 297 | **0.0%** | 1780.28 | 2119.80 | **110.60** | **0** | pass |
| `playwright-core@1.66.1` | 6P/0F/0S | 100.0% | 100.0%\* | 292 | 0.0% | **1470.96** | **2055.36** | 114.04 | 0 | pass |
| `playwriter@0.17.0` | 3P/3F/0S | 50.0% | 0.0% | 328 | 9.5% | 1876.73 | 2142.78 | 212.63 | 0 | pass |

\* Raw `playwright-core` captures an unlabeled screenshot (`page.screenshot({ scale: "device" })`) without accessibility ref badges or strict-CSP overlay rendering; it passes DPR and scroll checks on that baseline but provides none of the agent-facing visual overlay, iframe snapshot stitching, smart diff, or Markdown capabilities.

### Scenario Breakdown

| Scenario | Tool | Status | Visual | DPR Mismatch | Clipped Badges | Tokens | Fidelity | p50 (ms) | p95 (ms) | Measured Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `synthetic-form-and-validation` | `oxi-browser-use` | passed | pass | no | 0 | 223 | 100.0% | 1759.51 | 1776.46 | 0 errors across 7 actions |
| `synthetic-form-and-validation` | `playwright-core` | passed | pass | no | 0 | 175 | 100.0% | 1575.28 | 1598.52 | 0 errors across 7 actions |
| `synthetic-form-and-validation` | `playwriter` | passed | pass | no | 0 | 241 | 100.0% | 1925.48 | 2033.84 | 0 errors across 7 actions |
| `high-dpr-scroll-and-clipping-screenshot` | `oxi-browser-use` | passed | pass | **no** | **0** | 202 | **100.0%** | 1895.24 | 1952.87 | `png=1600x1200 dpr=2 badges=6 clipped=0 strictCsp=pass` |
| `high-dpr-scroll-and-clipping-screenshot` | `playwright-core` | passed | pass | no | 0 | 0 | 100.0% | 1519.44 | 1540.98 | `raw screenshot without a11y labels (1600x1200 @ dpr=2)` |
| `high-dpr-scroll-and-clipping-screenshot` | `playwriter` | **failed** | **fail** | **yes** | 0 | 153 | 50.0% | 1884.26 | 1941.08 | `png=800x600 expected=1600x1200 dpr=2 scroll=180->180 labels=8 cspViolations=1` |
| `shadow-dom-and-oopif-snapshot-fidelity` | `oxi-browser-use` | passed | pass | no | 0 | 197 | **100.0%** | 1801.04 | 1877.44 | `frames=2 shadowElements=6 smartDiff=diff` |
| `shadow-dom-and-oopif-snapshot-fidelity` | `playwright-core` | passed | pass | no | 0 | 83 | 50.0% | 1422.47 | 1605.18 | `iframeExpanded=false smartDiff=none (raw ariaSnapshot only)` |
| `shadow-dom-and-oopif-snapshot-fidelity` | `playwriter` | **failed** | pass | no | 0 | 153 | 75.0% | 1869.19 | 1921.98 | `shadow=true nestedShadow=true iframe=false smartDiff=true clickErrors=1` |
| `parallel-multi-session-cleanup` | `oxi-browser-use` | passed | pass | no | 0 | 0 | 100.0% | 2194.66 | 2250.72 | `sessions=3 tabs=6 surviving=0` |
| `parallel-multi-session-cleanup` | `playwright-core` | passed | pass | no | 0 | 0 | 100.0% | 2215.38 | 2510.99 | `sessions=3 tabs=6 surviving=0` |
| `parallel-multi-session-cleanup` | `playwriter` | passed | pass | no | 0 | 0 | 100.0% | 2215.21 | 2756.59 | `sessions=3 tabs=6 surviving=0 (direct CDP mode)` |
| `disconnect-reconnect-and-offline-doctor` | `oxi-browser-use` | passed | pass | no | 0 | 353 | 100.0% | 1397.67 | 1439.18 | CDP detach recovered transparently |
| `disconnect-reconnect-and-offline-doctor` | `playwright-core` | passed | pass | no | 0 | 229 | 100.0% | 1339.57 | 1358.88 | manual fresh CDP session attached |
| `disconnect-reconnect-and-offline-doctor` | `playwriter` | passed | pass | no | 0 | 530 | 100.0% | 1630.37 | 1644.97 | `executor.reset()` recovered cleanly |
| `markdown-extraction-pure-dom-vs-mdream` | `oxi-browser-use` | passed | pass | no | 0 | 510 | **100.0%** | 1452.68 | 1517.43 | `extractMs=20.18 tokens=510 reduction=71.2% shadow=true leaks=0` |
| `markdown-extraction-pure-dom-vs-mdream` | `playwright-core` | passed | pass | no | 0 | 681 | 23.2% | 1315.38 | 1439.94 | `innerText baseline: fidelity=0.232 leaks=3` |
| `markdown-extraction-pure-dom-vs-mdream` | `playwriter` | **failed** | pass | no | 0 | 564 | 42.6% | 1505.15 | 1622.51 | `Readability getPageMarkdown: extractMs=16 hits=4/17 shadow=false leaks=0` |

### Key Takeaways from the Three-Way Comparison

1. **Visual & Strict-CSP Fidelity:** On an `800x600 @ DPR=2` scrolled dashboard, `oxi-browser-use` renders crisp `1600x1200` device-pixel PNGs with 6 viewport-clamped, ancestor-clip-filtered ref badges via a CDP inspector stylesheet (`CSS.createStyleSheet`), causing **zero** `securitypolicyviolation` events even under `style-src 'none'; style-src-attr 'none'`. By contrast, `playwriter@0.17.0` downscales the output PNG to `800x600` (1× CSS pixels instead of 2× device pixels), labels 8 elements instead of 6, and triggers `1` CSP violation on `/dashboard-strict-csp`.
2. **Cross-Frame Snapshot Stitching:** Both `oxi-browser-use` and `playwriter@0.17.0` traverse open and nested Shadow DOM and support smart diffing on dynamic mutations. However, `oxi-browser-use` additionally stitches child frames into the unified snapshot (`frames=2`), allowing direct ref clicks inside embedded iframes (`100.0%` fidelity, `0` click errors), whereas both `playwriter@0.17.0` (`75.0%`, `1` click error) and raw `playwright-core` (`50.0%`) leave `iframe "Embedded Billing Panel"` unexpanded.
3. **Footprint & Latency:** `oxi-browser-use` adds ~260–310 ms per isolated browser scenario over raw `playwright-core` (for full CDP AX/DOM stitching, labeled overlay rendering, and smart waits) while remaining ~96 ms faster at p50 than `playwriter@0.17.0` (`1780.28 ms` vs `1876.73 ms`) and using **nearly half the peak runner RSS** (`110.60 MiB` vs `212.63 MiB`).

## Pure-DOM vs `@mdream/js@2.3.0` Markdown Evaluation

Measured from `bun run benchmarks/src/markdown-eval.ts --iterations 10 --markdown` (`2026-12-25T01:57:41Z`), plus the single-fixture `/docs-markdown` Mozilla Readability comparison from the three-way runner above.

### Aggregate Summary Across All 3 Fixtures (`docs-complex`, `dashboard-heavy-bloat`, `product-shadow-iframe`)

| Extractor | Avg Fidelity | Required Hits | Shadow DOM Coverage | Iframe Coverage | Bloat Leaks | Avg Tokens | Avg Reduction | Avg p50 (ms) | Avg p95 (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **`oxi-browser-use` `getPageMarkdown` (pure-DOM Shadow-piercing)** | **100.0%** | **43/43** | **11/11 (100.0%)** | 0/3 (0.0%) | **0** | 312 | 82.9% | 7.45 | 13.41 |
| `@mdream/js@2.3.0` (minimal preset on live `getCleanHTML`) | 84.5% | 34/43 | 11/11 (100.0%) | 0/3 (0.0%) | 0 | 305 | 83.3% | 7.60 | 9.41 |
| `@mdream/js@2.3.0` (minimal preset on raw HTML) | 72.1% | 28/43 | 2/11 (18.2%) | 0/3 (0.0%) | 1 | 289 | 84.5% | 1.26 | 4.27 |
| Static HTML-string baseline (no Shadow DOM / CSS visibility) | 59.9% | 24/43 | 2/11 (18.2%) | 0/3 (0.0%) | 6 | 290 | 84.4% | 0.35 | 0.61 |
| `@mdream/js@2.3.0` (default on raw HTML) | 53.3% | 28/43 | 2/11 (18.2%) | 0/3 (0.0%) | 16 | 946 | 50.0% | 1.77 | 2.29 |
| `playwright-core` `body.innerText()` baseline | 21.4% | 6/43 | 2/11 (18.2%) | 0/3 (0.0%) | 11 | 625 | 66.7% | 1.54 | 3.31 |

### Per-Fixture Breakdown

| Fixture | Extractor | Fidelity | Required Hits | Shadow DOM | Iframe | Bloat Leaks | Tokens | Reduction | p50 (ms) | p95 (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `docs-complex` | `oxi-pure-dom` | **100.0%** | **17/17** | **3/3 (100%)** | n/a | **0** | 510 | 71.2% | 7.63 | 16.35 |
| `docs-complex` | `mdream-minimal-clean-dom` | 82.4% | 13/17 | 3/3 (100%) | n/a | 0 | 495 | 72.0% | 8.19 | 11.04 |
| `docs-complex` | `mdream-minimal-raw-html` | 82.4% | 13/17 | 1/3 (33.3%) | n/a | 0 | 489 | 72.4% | 2.26 | 10.68 |
| `docs-complex` | `static-html-baseline` | 64.1% | 10/17 | 1/3 (33.3%) | n/a | 1 | 467 | 73.6% | 0.54 | 1.12 |
| `docs-complex` | `mdream-default-raw-html` | 62.4% | 13/17 | 1/3 (33.3%) | n/a | 4 | 929 | 47.5% | 2.49 | 3.46 |
| `docs-complex` | `playwriter` Readability\* | 42.6% | 4/17 | 0/3 (0%) | n/a | 0 | 564 | 68.1% | 16.00 | 16.00 |
| `docs-complex` | `playwright-inner-text` | 23.2% | 3/17 | 1/3 (33.3%) | n/a | 3 | 681 | 61.5% | 1.42 | 4.91 |
| `dashboard-heavy-bloat` | `oxi-pure-dom` | **100.0%** | **13/13** | n/a | n/a | **0** | 247 | 88.3% | 9.70 | 14.37 |
| `dashboard-heavy-bloat` | `mdream-minimal-raw-html` | 85.7% | 11/13 | n/a | n/a | 1 | 280 | 86.8% | 1.21 | 1.66 |
| `dashboard-heavy-bloat` | `mdream-minimal-clean-dom` | 82.7% | 10/13 | n/a | n/a | 0 | 244 | 88.5% | 9.39 | 11.28 |
| `dashboard-heavy-bloat` | `static-html-baseline` | 71.6% | 10/13 | n/a | n/a | 4 | 304 | 85.6% | 0.37 | 0.54 |
| `dashboard-heavy-bloat` | `mdream-default-raw-html` | 66.2% | 11/13 | n/a | n/a | 8 | 1328 | 37.2% | 2.42 | 2.95 |
| `dashboard-heavy-bloat` | `playwright-inner-text` | 22.6% | 2/13 | n/a | n/a | 5 | 799 | 62.2% | 1.93 | 2.82 |
| `product-shadow-iframe` | `oxi-pure-dom` | **100.0%** | **13/13** | **8/8 (100%)** | 0/3 (0%) | **0** | 179 | 89.3% | 5.01 | 9.50 |
| `product-shadow-iframe` | `mdream-minimal-clean-dom` | 88.5% | 11/13 | 8/8 (100%) | 0/3 (0%) | 0 | 177 | 89.5% | 5.21 | 5.90 |
| `product-shadow-iframe` | `mdream-minimal-raw-html` | 48.1% | 4/13 | 1/8 (12.5%) | 0/3 (0%) | 0 | 97 | 94.2% | 0.30 | 0.48 |
| `product-shadow-iframe` | `static-html-baseline` | 43.9% | 4/13 | 1/8 (12.5%) | 0/3 (0%) | 1 | 100 | 94.0% | 0.14 | 0.17 |
| `product-shadow-iframe` | `mdream-default-raw-html` | 31.4% | 4/13 | 1/8 (12.5%) | 0/3 (0%) | 4 | 581 | 65.4% | 0.41 | 0.47 |
| `product-shadow-iframe` | `playwright-inner-text` | 18.3% | 1/13 | 1/8 (12.5%) | 0/3 (0%) | 3 | 394 | 76.5% | 1.27 | 2.20 |

\* `playwriter` Readability (`getPageMarkdown`) was measured on `/docs-markdown` inside the 3-iteration comparative suite (`extractMs = 16 ms`).

### Evidence-Backed Recommendation on `@mdream/js`

**Recommendation: Do NOT add `@mdream/js` as a dependency of `oxi-browser-use`. Keep the zero-dependency, live Shadow-piercing pure-DOM `getPageMarkdown` extractor as the default.**

Measured evidence supporting this decision:

1. **Raw HTML string conversion cannot see live Shadow DOM or computed CSS visibility:** Running `@mdream/js@2.3.0` (`withMinimalPreset()`) directly on `page.content()` averaged **72.1%** fidelity versus **100.0%** for `oxi-browser-use` pure-DOM. It missed **81.8%** of Shadow DOM content (`2/11` vs `11/11` — including the entire Shadow-rendered hardware specification table on `product-shadow-iframe`, scoring just `48.1%`), leaked stylesheet-hidden content (`display: none` via `.promo-hidden` inside `<main>` on `dashboard-heavy-bloat`), and omitted GFM checkbox states (`[x]`/`[ ]`). Without `withMinimalPreset()`, default `@mdream/js` leaked **16** nav/cookie/hidden/footer sentinels and emitted **3.0× more tokens** (`946` vs `312`).
2. **Even when fed Shadow-pierced live DOM HTML, `@mdream/js` adds zero net advantage:** Piping `getCleanHTML(page, { pierceShadowDom: true })` into `@mdream/js` (`mdream-minimal-clean-dom`) solved the Shadow DOM and CSS-visibility blind spots (`11/11` Shadow DOM, `0` leaks), **but** was slightly slower at p50 (`7.60 ms` vs `7.45 ms`), reduced average tokens by only 7 tokens (`305` vs `312`, ~2.2%), and still scored lower (**84.5%** vs **100.0%**) because `@mdream/js` does not emit GFM task checkboxes (`[x]`/`[ ]`) and `getCleanHTML` strips non-semantic `class="language-*"` attributes needed for fenced code language tags.
3. **Zero-dependency purity & supply-chain hygiene:** Maintaining our self-contained pure-DOM converter avoids pulling `@mdream/js` and its transitive dependencies (`cac`, `pathe`) into `@oxi-browser-use/executor` while delivering higher semantic fidelity, 100% open Shadow DOM coverage, zero bloat leakage, and sub-10 ms p50 latency.
4. **When `@mdream/js` *would* make sense:** Only if a future caller needs offline, browser-less streaming HTML-to-Markdown conversion (`streamHtmlToMarkdown`) on raw HTTP responses where no live browser DOM exists — a separate concern that does not require coupling `@oxi-browser-use/executor` to an external library.

## Honest Limitations

1. **Direct CDP vs. Extension/Relay Architecture:** In production, `oxi-browser-use` routes sessions through its local multi-profile Rust daemon over private `0700`/`0600` `AF_UNIX` sockets (`cdp.sock`) and its MV3 extension's creation-time tab groups, whereas upstream `playwriter` connects via its local TCP relay and Chrome extension in headed mode. Because headless CI/benchmark hosts do not run a headed Chrome extension UI, the three-way comparative harness connects all three tools over direct isolated CDP against the same sandboxed `chrome-beta` binary. This fairly isolates executor, snapshot, visual overlay, Markdown, cleanup, and reconnect behavior, but does **not** benchmark extension tab-group IPC overhead or multi-profile Native Messaging routing.
2. **Single-Document Markdown vs. Nested Iframes:** On `product-shadow-iframe`, **all six** Markdown extractors scored `0/3` on the nested `<iframe src="/product-iframe-warranty">` addendum. Unlike `captureAccessibilitySnapshot` (which stitches child frames via CDP), `getPageMarkdown` currently evaluates the main document only. Cross-frame Markdown stitching is a clean future enhancement if iframe article extraction becomes a priority.
3. **In-Process Runner RSS vs. Browser Process Memory:** `Peak RSS (MiB)` measures the Bun benchmark runner process (`process.memoryUsage().rss`) across each adapter's scenarios; Chromium's own sandboxed subprocess memory is excluded from that figure and is comparable across all three adapters because all three drive the same `chrome-beta` binary.
4. **Synthetic Loopback Fixtures:** All pages are local `127.0.0.1:0` synthetic fixtures designed for deterministic, offline, CI-safe reproducibility without hitting external websites or anti-bot/CAPTCHA gates. Real-world production latency will additionally be dominated by network RTT and third-party page complexity.
5. **External Comparator Availability in Default CI:** Neither `playwriter` nor `@mdream/js` is declared in `package.json` or `bun.lock`. When `PLAYWRITER_BENCH_DIR` or `MDREAM_BENCH_DIR` is unset (default CI), both adapters report an explicit `skipped` status with the exact reason — never fabricating measurements.

## Reproduction Commands

### 1. Default Offline / Local Suite (No External Comparators)

Runs `oxi-browser-use` and `playwright-core` against local `127.0.0.1:0` fixtures (cleanly skipping `playwriter` and `@mdream/js` when env vars are unset):

```sh
bun install --frozen-lockfile
bun run benchmarks/src/index.ts --iterations 3 --markdown
bun run benchmarks/src/markdown-eval.ts --iterations 10 --markdown
```

### 2. Full Three-Way Comparative & `@mdream/js` Run (Isolated Temporary Directory)

Installs `playwriter@0.17.0` and `@mdream/js@2.3.0` strictly into a disposable temp directory outside the repository, disables upstream telemetry, runs both suites, and deletes the temporary directory automatically on exit:

```sh
TMPBENCH="$(mktemp -d "${TMPDIR:-/tmp}/oxi-comparators-XXXXXX")"
trap 'rm -rf "$TMPBENCH"' EXIT

(
  cd "$TMPBENCH"
  bun init -y >/dev/null 2>&1 || true
  bun add --no-save playwriter@0.17.0 @mdream/js@2.3.0
)

PLAYWRITER_BENCH_DIR="$TMPBENCH" \
MDREAM_BENCH_DIR="$TMPBENCH" \
PLAYWRITER_TELEMETRY=0 \
DO_NOT_TRACK=1 \
  bun run benchmarks/src/index.ts --iterations 3 --markdown

MDREAM_BENCH_DIR="$TMPBENCH" \
  bun run benchmarks/src/markdown-eval.ts --iterations 10 --markdown
```

### 3. Machine-Readable JSON Export

Both scripts accept `--json`, `--markdown`, `--out-json <path>`, `--out-md <path>`, and `--iterations <n>`:

```sh
bun run benchmarks/src/index.ts --iterations 3 --out-json /tmp/bench-report.json --out-md /tmp/bench-report.md
bun run benchmarks/src/markdown-eval.ts --iterations 10 --out-json /tmp/md-eval.json --out-md /tmp/md-eval.md
```
