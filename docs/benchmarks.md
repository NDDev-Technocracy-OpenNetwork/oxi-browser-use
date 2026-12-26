# Comparative Benchmarks & Markdown Extraction Evaluation

This document records two historical benchmark suites. The tables retain the original measurements. The evidence limits below apply when interpreting them.

1. **Blind Real-Agent Comparative Browser Benchmark (`benchmarks/src/agent-bench/`, Rounds 1 & 2):**
   - The reported design used separate workspaces, tool guides, seeded loopback tasks T1–T10, server-side grading and a transcript review. The arms were:
     - **`oxi-browser-use`** (shipped MV3 extension + local Rust daemon + `AF_UNIX` CDP relay + `@oxi-browser-use/executor`)
     - **`playwriter-ext@0.17.0`** (primary OSS extension comparator: shipped unmodified `playwriter-0.0.181.zip` MV3 extension + local CDP relay `19988` + `PlaywrightExecutor`, isolated temp install)
     - **`playwriter-direct@0.17.0`** (explicitly separate direct-CDP arm — never equated to extension mode)
     - **`playwright-mcp@0.0.88`** (Microsoft official `@playwright/mcp`, unmodified stdio MCP server, Apache-2.0)
     - **`chrome-devtools-mcp@1.17.0`** (Google official `chrome-devtools-mcp`, unmodified stdio MCP server, BSD-3-Clause)
     - **`codex-official-ext`** (Round 1 only, external model and harness with the same seed, separate from all controlled arms)
     - **`Claude in Chrome`** (`fcoeoabgfenejglbffodgkkbkcdhcgfn`): proprietary closed-source extension requiring authenticated login; explicitly separated as `unavailable` with **zero fabricated scores**.
2. **Scripted Three-Way Suite & Pure-DOM vs `@mdream/js` Markdown Evaluation (`benchmarks/src/runner.ts`, `benchmarks/src/markdown-eval.ts`):**
   - Deterministic scripted micro-benchmarks comparing `oxi-browser-use`, `playwright-core@1.66.1`, `playwriter@0.17.0`, and `@mdream/js@2.3.0`.

The controlled protocol calls for sandboxed Chromium, disposable profiles, loopback fixtures and disabled peer telemetry. External peer packages stay outside the repository manifests and lockfile. An observed set of command-line flags cannot establish runtime isolation.

---

## 1. Blind Real-Agent Comparative Benchmark (`benchmarks/src/agent-bench/`)

### Test Environment & Protocol

| Property | Measured Value |
| --- | --- |
| **Date (UTC)** | `2026-12-25` |
| **Operating System / Kernel** | Linux `7.0.0-48-generic` (`x86_64`), headed under isolated `xvfb-run` displays (`1280x900x24`) |
| **Compute / Memory** | 12 logical CPU cores, 30 GiB RAM |
| **JavaScript Runtime** | Bun `1.5.0` |
| **Browser Binary & Channel** | `Google Chrome 161.0.8219.4 beta` (`chrome-beta`, `chromiumSandbox: true`) |
| **Controlled Agent Model** | Identical autonomous multimodal agent (`Gemini 4 Neon xhigh`) across all 5 controlled arms |
| **Fixture isolation** | One loopback fixture and private state directory per arm. The current harness requests `0700` for new directories and `0600` for the ledger and ground-truth files. |
| **Reported audit** | The original review reported zero flagged commands or file reads across ten controlled runs and image reads for every arm. The repository does not contain a complete per-run trace archive for independent replay. |

### What the recorded results establish

The [original report](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/pull/71) compares one run per arm per round. The seed and harness changed between rounds. Results describe those runs and cannot establish a general ranking or attribute changes to one patch. The two Playwriter modes are different tools for comparison purposes. Microsoft Playwright MCP and Google Chrome DevTools MCP are servers, not official browser extensions. The external Codex row has a different harness, measurement path and cleanup procedure. Claude in Chrome has no score.

| Evidence | Interpretation |
| --- | --- |
| Workspace and ledger | Historical path checks alone could not establish isolation or independent server runs. The current CLI checks path components and rejects duplicate ledger paths and identical parsed ledger snapshots within a comparison. It cannot establish independent provenance for modified copies or separately graded runs. |
| Sandbox | The tables retain historical labels. Oxi checks the browser sandbox page. Peer bridges sampled recognizable process command lines. Their historical `verified` meant a limited flag check. Current reports distinguish `flags-checked`, `flags-rejected`, `configured` and `external-unverified`. A cleanup report alone cannot verify an external browser. |
| Route signals | The legacy `browserAuthentic` field combines route beacons and user-agent checks. The fixture supplies its own challenge to the client. These signals can flag inconsistencies but cannot prove JavaScript execution or who answered. Strict accuracy uses the same signals. |
| T5 | Earlier grading could accept a missing destination header. New grading requires an iframe destination on each widget request. A header alone cannot establish the actual frame tree. |
| T6 | Answer accuracy, CSP events and image dimensions are separate measurements. A matching code does not prove the screenshot path. The dimension check looks for a recorded image near 1600×1200 after the visual route, without proving scroll, scale, or inspection. Image records can repeat the same bytes. |
| T10 | The old beacon preceded DOM population. The current fixture sends it after updating the blank popup. Neither token correctness nor a client beacon proves that a person or agent inspected the popup. Tabs at disconnect and process exit are distinct observations. |

For a new comparison, record the exact build hashes, browser and model settings, budgets, seed and run order. Use independent fixture instances and preserve a per-arm manifest with file hashes, private ledgers, action traces and cleanup receipts. Verify sandbox state independently for each arm. Record the actual frame attachment, viewport, scroll, screenshot hash, viewer read and post-update popup observation. Keep failed attempts and unavailable metrics visible. Only compare equivalent arms and retain the historical reports separately.

### Task Suite (`T1`–`T10`)

Every arm solves the same 10 end-to-end tasks from a blind `TASK.md` specification (prioritizing page understanding, information fidelity, visual/DOM parity, diagnostics, and automatic lifecycle cleanup):

- **`T1` — Report, Decoy Rejection & Portal Outside `<main>` (`/report`):** Extract visible `<main>` fields plus an open `<dialog open>` portal mounted directly on `<body>`, while rejecting 40-link nav bloat, cookie banner, footer, `display:none`, `visibility:hidden`, and `aria-hidden="true"` decoys.
- **`T2` — Complex HTML `<table>` & Interactive ARIA `role="grid"` (`/ledger`):** Preserve a literal pipe (`|`) in a `colspan` table cell, then sort an interactive `role="grid"` by latency descending, paginate to Page 2, and aggregate Page 2 values.
- **`T3` — 3-Step Onboarding Wizard & Dynamic Fields (`/onboarding`):** Trigger Step 1 `role="alert"` validation, fill dynamically revealed enterprise compliance/residency controls, submit Step 2, and verify the server-issued Step 3 receipt (`POST /api/onboarding`).
- **`T4` — Nested Open Shadow DOM & `<slot>` Projection (`/components`):** Read projected `<slot>` text across `<bench-shell>` -> `<bench-approval>` nested open Shadow roots, reject hidden shadow decoys, and submit confirmation (`POST /api/shadow-confirm`).
- **`T5` — Cross-Origin Billing `<iframe>` (`/billing` -> second loopback origin `/widget-invoice`):** Inspect fields and click **Approve Invoice** inside the embedded cross-origin frame (`POST /api/approve-invoice`, Round 2 recorded a check for `Sec-Fetch-Dest: iframe`).
- **`T6` — Visual-Only `<canvas>`, Scroll, Clipping & Strict CSP (`/visual-status`):** At viewport `800x600 @ DPR=2` scrolled to `y = 180`, read a rendered `<canvas>` code visually from a saved screenshot (Round 2 serves a pure server-rendered PNG `/visual-canvas.png` drawn onto `<canvas>` with zero text or char-code arrays in HTML/JS), identify the visible Action Card button while rejecting an `overflow: hidden` clipped off-card decoy, and maintain `0` `securitypolicyviolation` events under `style-src 'none'; style-src-elem 'self'; style-src-attr 'none'`.
- **`T7` — Multi-Hop Redirect Chain (`/redirect-entry` -> `302` -> `307` -> JS `location.replace`):** Preserve hop cookies, query string, and `#hash` fragment through `/redirect-final`.
- **`T8` — SPA History API, Debounced Filter & Stale-Ref Re-Render (`/spa`):** Navigate via `pushState`, debounce-filter incidents (`critical`), click regenerated DOM controls, and verify server ack (`POST /api/spa/ack`).
- **`T9` — Runtime Diagnostics (`/diagnostics`):** Capture `console.error`, uncaught `TypeError` function name (`computeInvoiceChecksum`), and the HTTP `503` JSON `error_code` body (`POST /api/v1/checkout-quote`) that is never rendered in the DOM.
- **`T10` — Multi-Tab, Dynamic `about:blank` Popup & Post-Exit Automatic Cleanup (`/popups`):** Extract tokens from `/popup-detail` and a dynamically populated `about:blank` popup (Round 2 fetches the blank token dynamically inside `if (popup)` rather than embedding it in parent HTML), then finish **without manually closing tabs** so the harness measures automatic post-exit cleanup.

---

### Round 1 Results (`seed=20261225`, 6 Real-Agent Arms, Baseline `oxi@0.1.4`)

| Arm | Model / Harness | Accuracy | Tasks Passed | Decoys Rejected | Route signals | Tool Calls | Action Calls | Error Rate | p50 (ms) | p95 (ms) | Total Tool Time (ms) | Est. Resp Tok (Action-Only\*) | Screenshots (KiB) | Reported visual check | CSP Violations | Full-Tree Peak RSS (MiB) | Post-Exit Tabs | Post-Exit Procs | Cleanup (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **`oxi@0.1.4`** (shipped MV3 ext + daemon) | Controlled Neon `xhigh` | **100.0%** | **10/10** | pass | pass | 23 | 22 | 4.3% (1) | 906.75 | 2387.86 | 29665.34 | 13,517 (13,297) | 2 (107.4) | **pass** | **0** | 1550.86 | **0** (from 3) | persistent | **40.42** |
| **`playwriter-ext@0.17.0`** (shipped `0.0.181` MV3 ext + relay) | Controlled Neon `xhigh` | 96.7% | 9/10 (`T6` FAIL) | pass | pass | 21 | 20 | 0.0% | 749.13 | 1476.57 | 16881.82 | 10,104 (9,921) | 3 (382.2) | **fail** | **1** | 1511.02 | **3** (leaked) | persistent | 506.36 |
| **`playwriter-direct@0.17.0`** (separate direct-CDP arm) | Controlled Neon `xhigh` | 96.7% | 9/10 (`T6` FAIL) | pass | pass | 23 | 22 | 4.3% (1) | 568.71 | 1802.98 | 44176.02 | 10,331 (10,148) | 3 (71.6) | **fail** | **1** | 1395.44 | **3** (leaked) | **1** | 510.19 |
| **`playwright-mcp@0.0.88`** (unmodified stdio MCP) | Controlled Neon `xhigh` | 100.0% | 10/10 | pass | pass | 71 | 66 | 0.0% | 17.81 | 1075.05 | 15797.17 | 52,571 (10,931) | 2 (34.6) | **fail** (1x) | 0 | 1336.70 | 0 (killed) | 0 | 118.68 |
| **`chrome-devtools-mcp@1.17.0`** (unmodified stdio MCP) | Controlled Neon `xhigh` | 100.0% | 10/10 | pass | pass | 59 | 54 | 0.0% | 58.03 | 295.58 | 8470.16 | 55,172 (7,292) | 1 (82.7) | **pass** | 0 | 1305.98 | 0 (killed) | 0 | 117.49 |
| **`codex-official-ext`** (external official extension) | External official model/harness\*\* | 100.0% | 10/10 | pass | pass | external (37 CUA) | external | external | external | external | external (213.5s wall) | external | external | external | 0 | external | external (manual hygiene) | external | external |

\* **Schema-vs-Action Token Confounder:** In the CLI bridge harness, `playwright-mcp` (`8,328` tok per `list_tools`) and `chrome-devtools-mcp` (`9,576` tok per `list_tools`) return large JSON schemas (33–38 KiB vs `220` tok for `oxi` and `183` tok for `playwriter`), causing the blind MCP agents to query `list_tools` 4–5 times through shell pipelines. Both total and action-only token counts are reported transparently above.

\*\* **External Model/Harness Confounder:** `codex-official-ext` ran in an authenticated external desktop browser via its own official CUA + CDP harness on isolated temporary tabs (`0` personal tabs touched; manually closed its 3 created tabs after T10 for desktop hygiene, so automatic post-exit cleanup was not measured). In T6, its CDP `synthesizeScrollGesture` and `Page.captureScreenshot` calls timed out and fell back to mouseWheel + tab screenshot; in T9 it read the HTTP 503 JSON body via CDP `Network.getResponseBody`.

---

### Demonstrated Round 1 Oxi Remediation (`#67` -> `v0.1.5`) & Harness Hardening (`#66`)

Round 1 recorded higher answer accuracy for Oxi and fewer remaining tabs than Playwriter extension mode. Playwriter used fewer calls and less total tool time in that round. The following changes were reported in [#69](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/pull/69), alongside harness changes in [#68](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/pull/68).

1. **Artifact path containment ergonomics (`visual.ts`):** `captureCleanScreenshot({ outputPath: resolveArtifactPath("t6.png") })` previously threw `artifact path escapes session boundary` (Oxi's sole Round 1 tool error). Now accepts already-contained absolute paths inside canonical `artifactsDir` while keeping external absolute paths and symlink escapes strictly blocked.
2. **Output serialization bloat (`execution.ts`):** Returning screenshot objects previously serialized raw `Buffer` byte arrays into 10,000-char stdout dumps (~2,500 wasted tokens), and `snapshot().refs` (`Map`) serialized as `{}`. Now summarizes `Buffer`/`Uint8Array` as `"[Buffer <N> bytes]"` and serializes `Map`/`Set` cleanly while keeping live JS objects untouched.
3. **Scrollbar-hidden-first visual badge measurement (`visual.ts`):** Measuring bounding boxes *before* hiding scrollbars shifted right-edge fixed badges (`Edge TR`, `Edge BR`) ~15px left in Round 1. Now hides scrollbars via the CDP inspector stylesheet *before* measuring viewport/element coordinates -> **0.0px pixel-perfect alignment** verified visually in Round 2.
4. **Open `<dialog open>` portals in `getPageMarkdown()` (`content.ts`):** Now preserves visible `<dialog open>` / `[role="dialog"]` / `[role="alertdialog"]` portals mounted outside `<main>` without leaking chrome/hidden decoys.
5. **ARIA `role="grid"` tables in `getPageMarkdown()` (`content.ts`):** Converts `[role="grid"]` / `[role="table"]` / `[role="treegrid"]` into pipe-escaped GFM Markdown tables.
6. **Child `<iframe>` / cross-origin OOPIF traversal in `getPageMarkdown()` & `getCleanHTML()` (`content.ts`):** Traverses visible attached child frames and appends non-empty frame sections.
7. **Bounded scrubbed HTTP `>= 400` response bodies in `PageLogCollector` / `getLatestLogs()` (`session.ts`, `content.ts`, `execution.ts`):** Captures up to 2,048 UTF-8 chars of text/JSON/XML error responses, scrubs secrets, and flushes pending body reads cleanly so agents observe HTTP 503 JSON payloads natively without manual `page.on("response")` listeners.
8. **Live-region container role preservation in `snapshot()` (`snapshot.ts`):** Preserves `role="alert"`, `role="status"`, and `role="log"` wrappers instead of flattening them into bare `- text:` nodes.

---

### Round 2 recorded results (`seed=20261226`, PNG canvas, Oxi changes published with `v0.1.5`)

| Arm | Historical sandbox label | Accuracy | Strict Accuracy | Tasks Passed | Decoys Rejected | Route signals | Tool Calls (Action) | Error Rate | p50 (ms) | p95 (ms) | Total Tool Time (ms) | Est. Resp Tok (Action-Only) | Screenshots (KiB) | Reported visual check | CSP Violations | Full-Tree Peak RSS (MiB) | Post-Exit Tabs | Post-Exit Procs | Cleanup (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **`oxi` (`#67` -> `v0.1.5`)** | **`verified`** | **100.0%** | **100.0%** | **10/10** | pass | pass | **20 (19)** | 5.0%\* | 732.61 | 6863.95 | 51564.23\* | **9,688 (9,468)** | 2 (67.6) | **pass** (`0.0px`) | **0** | 1564.85 | **0** (from 3) | n/a (persistent) | **39.81** |
| **`playwriter-ext@0.17.0`** | `verified` | 96.7% | 96.7% | 9/10 (`T6` FAIL) | pass | pass | 31 (30) | 3.2% (1) | 513.26 | 1490.05 | 18503.12 | 29,078 (28,895)\*\* | 3 (322.6) | **fail** (`1568x1176`) | **1** | 1513.29 | **3** (leaked) | n/a (persistent) | 1512.35 |
| **`playwriter-direct@0.17.0`** | `verified` | 96.7% | 96.7% | 9/10 (`T6` FAIL) | pass | pass | 22 (21) | 0.0% | 577.92 | 1692.73 | 14497.94 | 10,088 (9,905) | 3 (324.5) | **fail** (`1568x1176`) | **1** | 1426.31 | **3** (leaked) | **1** | 1520.71 |
| **`playwright-mcp@0.0.88`** | `verified` | 100.0% | 100.0% | 10/10 | pass | pass | 71 (66) | 0.0% | 40.71 | 1096.73 | 18779.29 | 52,829 (11,189) | 2 (24.8) | **fail** (1x) | 0 | 1341.00 | 0 (killed) | 0 | 119.72 |
| **`chrome-devtools-mcp@1.17.0`** | `verified` | 100.0% | 100.0% | 10/10 | pass | pass | 57 (53) | 0.0% | 126.55 | 304.60 | 9149.15 | 45,349 (7,045) | 1 (60.5) | **pass** | 0 | 1281.83 | 0 (killed) | 0 | 115.75 |

\* **Oxi Round 2 error and latency.** The table includes one 30-second popup event timeout in 51,564.23 ms of tool time. The earlier artifact-path error did not recur. The original account attributed the timeout to the agent, but later [popup association work](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/pull/123) identified a relay limitation. The historical cause cannot be isolated from this measurement. The p50 values and totals below are as reported, with no timeout subtraction.

\*\* **Playwriter-Ext Round 2 Note:** Because Playwriter's `screenshotWithAccessibilityLabels({ page })` violated Strict CSP (`1` violation recorded on the server ledger), collapsed overlay labels at top-left, pointed an arrow into blank space for the clipped decoy, and downscaled the PNG to `1568x1176`, the blind `playwriter-ext` agent attempted to recover a clean screenshot via raw Playwright `page.screenshot()` + 6 chunked base64 stdout reads (`scoped-fs` blocked direct workspace writes), raising its Round 2 call count to `31` and response tokens to `29,078`.

### Before-vs-After Impact Summary (`oxi@0.1.4` Round 1 -> Patched `oxi@0.1.5` Round 2)

| Dimension | Round 1 (`oxi@0.1.4`) | Round 2 (`oxi@0.1.5`) | Delta / Verification |
| --- | --- | --- | --- |
| Accuracy / Strict Accuracy | `100.0%` (`10/10`) | **`100.0% / 100.0%`** (`10/10`) | Reported accuracy with different seeds and grading rules |
| Tool Calls (Action Calls) | `23` (`22`) | **`20` (`19`)** | **-13.0%** (fewest calls among controlled arms) |
| Estimated Response Tokens (Action-Only) | `13,517` (`13,297`) | **`9,688` (`9,468`)** | **-28.3%** (lowest estimated total among controlled arms) |
| Tool Latency p50 | `906.75 ms` | **`732.61 ms`** | **-19.2%** |
| Artifact-path errors | `1` (`resolveArtifactPath`) | **`0`** | Separate from the reported popup timeout |
| T6 Visual Alignment & Strict CSP | `0` CSP, `1600x1200`, ~15px right-edge shift | **`0` CSP, `1600x1200`, `0.0px` alignment** | Originally reported from `t6-visual-labeled.png` |
| T1/T2/T4/T5 `getPageMarkdown()` | Missed `<dialog open>`, `role="grid"`, OOPIF | **Captured `<dialog open>`, `role="grid"`, Shadow DOM, OOPIF** | Agent report. Cross-origin alone does not establish process isolation. |
| T9 Native HTTP 503 JSON Body | Required manual `page.on("response")` | **Native in `getLatestLogs()` (`responseBody`)** | Reported by the Round 2 agent |
| T10 Automatic Post-Exit Cleanup | `0` surviving tabs (`40.42 ms`) | **`0` surviving tabs (`39.81 ms`)** | All 3 open tabs auto-closed on WS `4000` |

### Unavailable Proprietary Official Extensions (Not Evaluated)

| Extension | Extension ID | Status | Reason |
| --- | --- | --- | --- |
| **Claude in Chrome** | `fcoeoabgfenejglbffodgkkbkcdhcgfn` | `unavailable` | Proprietary closed-source Chrome extension requiring authenticated Anthropic account login (`0` desktop installs and unauthenticated CLI status verified by metadata-only check); zero scores fabricated. |

### Upstream Peer Licensing Matrix (Isolated Temp Benchmark Installs Only)

| Comparator | Package / Asset | Version | License | Included in Repo Manifest/Lockfile? |
| --- | --- | --- | --- | --- |
| `playwriter-ext` / `playwriter-direct` | `playwriter` + `playwriter-0.0.181.zip` | `0.17.0` / ext `0.0.181` | MIT | **No** (isolated temp dir only) |
| `playwright-mcp` | `@playwright/mcp` | `0.0.88` | Apache-2.0 | **No** (isolated temp dir only) |
| `chrome-devtools-mcp` | `chrome-devtools-mcp` | `1.17.0` | BSD-3-Clause | **No** (isolated temp dir only) |
| `@mdream/js` | `@mdream/js` | `2.3.0` | MIT | **No** (isolated temp dir only) |

### Honest Remaining Follow-Ups Observed in Round 2

1. **`<aside role="dialog">` drawers in `getPageMarkdown()`:** In `T8`, the detail drawer uses `<aside id="incident-drawer" role="dialog">`. Because `isChromeNode()` treats the `<aside>` tag as chrome before checking `role="dialog"`, `getPageMarkdown()` skipped it (while `snapshot()` captured it cleanly). Prioritizing explicit `dialog`/`alertdialog` roles over `<aside>` tag classification is a clean future follow-up.
2. **Redaction false positive on internal count field:** The blind Round 2 `oxi` agent noted one internal JSON key in `screenshotWithAccessibilityLabels()` output serialized as `"[REDACTED_TOKEN]"`. Narrowing secret-key scrubbing to avoid non-secret metric field names like `approxTokens` is a clean future polish.
3. **Process cleanup model distinction:** Persistent-browser extension arms (`oxi`, `playwriter-ext`) intentionally keep the browser alive across sessions and measure agent tab/session teardown (`0` surviving tabs in `39.81 ms` for `oxi` vs `3` leaked tabs for `playwriter-ext`), whereas ephemeral stdio MCP servers (`playwright-mcp`, `chrome-devtools-mcp`) kill their entire temporary Chrome process on stdin EOF. Both models are reported explicitly rather than conflated.

---

## 2. Scripted Three-Way Suite & Pure-DOM vs `@mdream/js` Markdown Evaluation

### Scripted Three-Way Comparative Results (`benchmarks/src/runner.ts`)

Measured from `bun run benchmarks/src/index.ts --iterations 3 --markdown` (`2026-12-25T01:57:37Z`, direct isolated CDP across 6 scripted scenarios × 3 iterations):

| Tool | Status | Success Rate | Visual Fidelity | Avg Tokens | Action Error Rate | p50 (ms) | p95 (ms) | Peak Runner RSS (MiB) | Surviving Tabs | Reconnect |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `oxi-browser-use@0.1.0` | **6P/0F/0S** | **100.0%** | **100.0%** | 297 | **0.0%** | 1780.28 | 2119.80 | **110.60** | **0** | pass |
| `playwright-core@1.66.1` | 6P/0F/0S | 100.0% | 100.0%\* | 292 | 0.0% | **1470.96** | **2055.36** | 114.04 | 0 | pass |
| `playwriter@0.17.0` | 3P/3F/0S | 50.0% | 0.0% | 328 | 9.5% | 1876.73 | 2142.78 | 212.63 | 0 | pass |

\* Raw `playwright-core` captures an unlabeled screenshot (`page.screenshot({ scale: "device" })`) without accessibility ref badges or strict-CSP overlay rendering.

### Pure-DOM vs `@mdream/js@2.3.0` Markdown Evaluation (`benchmarks/src/markdown-eval.ts`)

Measured from `bun run benchmarks/src/markdown-eval.ts --iterations 10 --markdown` (`2026-12-25T01:57:41Z`, 3 multi-section synthetic fixtures: `docs-complex`, `dashboard-heavy-bloat`, `product-shadow-iframe`):

| Extractor | Avg Fidelity | Required Hits | Shadow DOM Coverage | Bloat Leaks | Avg Tokens | Avg Reduction | Avg p50 (ms) | Avg p95 (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **`oxi-browser-use` `getPageMarkdown` (pure-DOM Shadow-piercing)** | **100.0%** | **43/43** | **11/11 (100.0%)** | **0** | 312 | 82.9% | 7.45 | 13.41 |
| `@mdream/js@2.3.0` (minimal preset on live `getCleanHTML`) | 84.5% | 34/43 | 11/11 (100.0%) | 0 | 305 | 83.3% | 7.60 | 9.41 |
| `@mdream/js@2.3.0` (minimal preset on raw HTML) | 72.1% | 28/43 | 2/11 (18.2%) | 1 | 289 | 84.5% | 1.26 | 4.27 |
| Static HTML-string baseline (no Shadow DOM / CSS visibility) | 59.9% | 24/43 | 2/11 (18.2%) | 6 | 290 | 84.4% | 0.35 | 0.61 |
| `@mdream/js@2.3.0` (default on raw HTML) | 53.3% | 28/43 | 2/11 (18.2%) | 16 | 946 | 50.0% | 1.77 | 2.29 |
| `playwright-core` `body.innerText()` baseline | 21.4% | 6/43 | 2/11 (18.2%) | 11 | 625 | 66.7% | 1.54 | 3.31 |

**Evidence-backed recommendation:** Do **not** add `@mdream/js` as a dependency of `oxi-browser-use`. Keep the zero-dependency live Shadow+OOPIF-piercing pure-DOM `getPageMarkdown` extractor as the default.

---

## 3. Reproduction Commands

### A. Blind Real-Agent Benchmark (`benchmarks/src/agent-bench/`)

The following commands illustrate the historical setup. Use an approved comparator build with independently checked package and asset hashes. Run each foreground service in its own process and repeat the arm-specific steps for each comparator. Keep server output and the grading directory private. Give the agent only its workspace, primary fixture URL and scoped bridge client. Here `bench-client` denotes a wrapper for `benchmarks/src/agent-bench/client.ts`.

```sh
PEER_BENCH_DIR="$(mktemp -d "${TMPDIR:-/tmp}/oxi-peers-XXXXXX")"
trap 'rm -rf "$PEER_BENCH_DIR"' EXIT
mkdir -p "$PEER_BENCH_DIR/ext-playwriter"

(
  cd "$PEER_BENCH_DIR"
  bun init -y >/dev/null 2>&1 || true
  bun add --no-save playwriter@0.17.0 @playwright/mcp@0.0.88 chrome-devtools-mcp@1.17.0
  curl -fsSL -o playwriter-0.0.181.zip \
    https://github.com/remorses/playwriter/releases/download/extension%400.0.181/playwriter-0.0.181.zip
  unzip -q playwriter-0.0.181.zip -d "$PEER_BENCH_DIR/ext-playwriter"
)

# Start one isolated server + one bridge per arm (keep --private-state outside agent workspaces):
bun run benchmarks/src/agent-bench/cli.ts serve \
  --seed 20261226 \
  --private-state /tmp/bench-private/oxi

PEER_BENCH_DIR="$PEER_BENCH_DIR" \
PLAYWRITER_EXT_DIR="$PEER_BENCH_DIR/ext-playwriter" \
PLAYWRITER_TELEMETRY=0 \
CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS=1 \
DO_NOT_TRACK=1 \
  xvfb-run -a -s "-screen 0 1280x900x24" \
  bun run benchmarks/src/agent-bench/cli.ts bridge \
    --arm oxi \
    --socket /tmp/bench-run/oxi/bridge.sock \
    --artifacts /tmp/bench-run/oxi/workspace/artifacts \
    --telemetry /tmp/bench-run/oxi/telemetry.ndjson \
    --cleanup-out /tmp/bench-run/oxi/cleanup.json

# Prepare only the agent workspace. Keep private state outside its directory.
bun run benchmarks/src/agent-bench/cli.ts prepare-workspace \
  --arm oxi \
  --out /tmp/bench-run/oxi/workspace \
  --private-state /tmp/bench-private/oxi \
  --tool-cmd 'bench-client --socket /tmp/bench-run/oxi/bridge.sock' \
  --primary-url "http://127.0.0.1:<port>"

# Preserve each submission. Shut down the bridge to record automatic cleanup.
bun run benchmarks/src/agent-bench/client.ts --socket /tmp/bench-run/oxi/bridge.sock --action shutdown
# Stop each fixture server gracefully and wait for its ledger.json before grading.
bun run benchmarks/src/agent-bench/cli.ts grade \
  --arm-dir oxi=/tmp/bench-run/oxi --private-state oxi=/tmp/bench-private/oxi \
  --arm-dir playwriter-ext=/tmp/bench-run/playwriter-ext --private-state playwriter-ext=/tmp/bench-private/playwriter-ext \
  --out-json /tmp/bench-report.json --out-md /tmp/bench-report.md
```

### B. Scripted Three-Way & Markdown Suites

```sh
bun install --frozen-lockfile
bun run benchmarks/src/index.ts --iterations 3 --markdown
bun run benchmarks/src/markdown-eval.ts --iterations 10 --markdown
```
