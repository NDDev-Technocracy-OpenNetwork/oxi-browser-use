// SPDX-License-Identifier: Apache-2.0

// Real sandboxed Chrome page-engine quality and regression suite:
// exercises BOTH the pure-Rust declarative CDP page engine (`oxi-browser-use page ...` CLI and
// `oxi-browser-use mcp` `page_*` tools) AND Bun+Playwright (`@oxi-browser-use/executor`) against
// identical local HTML fixtures in the same Chrome Beta stack.
//
// Runs when `OXI_E2E=1` (`just e2e`). Missing prerequisites fail explicitly instead of skipping.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, readFileSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  captureAccessibilitySnapshot,
  captureCleanScreenshot,
  getCleanHTML,
  getLatestLogs,
  getPageMarkdown,
  inspect,
  readPngDimensions,
  refToLocator,
  screenshotWithAccessibilityLabels,
  waitForPageLoad,
} from "./index.ts";
import {
  type ChromeProfile,
  IntegratedStack,
  isObject,
  type JsonObject,
  LAUNCH_TIMEOUT_MS,
  type OpenedSession,
  waitFor,
} from "./testing/integrated-stack.ts";

const SYNTHETIC_PASSWORD_INITIAL = "fake-never-read-999";
const SYNTHETIC_PASSWORD_ATTEMPT = "fake-attempt-pw-777";
const SYNTHETIC_BEARER = "fake_token_abc123";
const SYNTHETIC_API_KEY = "fake_secret_xyz";
const STALE_TARGET = "stale snapshot target (capture a fresh snapshot)";
const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;

interface CliRunResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly wallMs: number;
  readonly maxRssKiB: number;
  readonly json: JsonObject | null;
}

interface ParityFixtureServer {
  readonly port: number;
  readonly origin: string;
  readonly widgetOrigin: string;
  readonly protectedOrigin: string;
  close(): void;
}

interface ParityTelemetry {
  readonly coldCliMs: Record<string, number>;
  readonly warmMcpMs: Record<string, number>;
  readonly warmTsMs: Record<string, number>;
  coldTsExecutorMs: number;
  readonly peakRssKiB: {
    rustColdCliMax: number;
    rustMcpWarm: number;
    tsColdExecutor: number;
    tsHarnessCurrent: number;
  };
  readonly outputSizes: {
    snapshot: {
      rustChars: number;
      rustTokens: number;
      tsChars: number;
      tsTokens: number;
    };
    markdown: {
      rustChars: number;
      rustTokens: number;
      tsChars: number;
      tsTokens: number;
    };
    cleanHtml: {
      rustChars: number;
      rustTokens: number;
      tsChars: number;
      tsTokens: number;
    };
  };
  readonly matrix: Record<string, "pass" | "fail">;
}

function toKiBFromResourceUsage(maxRssRaw: number | undefined): number {
  if (typeof maxRssRaw !== "number" || !Number.isFinite(maxRssRaw) || maxRssRaw <= 0) {
    return 0;
  }
  // Bun's `resourceUsage().maxRSS` reports bytes on Linux and macOS (e.g. >= 1_000_000 for a
  // multi-megabyte process); guard against KiB outputs if an older runtime reports KiB directly.
  return maxRssRaw >= 512 * 1024 ? Math.round(maxRssRaw / 1024) : Math.round(maxRssRaw);
}

function readProcVmHwmKiB(pid: number): number | null {
  if (process.platform !== "linux" || pid <= 0) {
    return null;
  }
  try {
    const status = readFileSync(`/proc/${pid}/status`, "utf8");
    const match = /^VmHWM:\s+(\d+)\s+kB$/m.exec(status);
    return match?.[1] !== undefined ? Number.parseInt(match[1], 10) : null;
  } catch {
    return null;
  }
}

function currentProcessRssKiB(): number {
  return Math.round(process.memoryUsage.rss() / 1024);
}

function roundMs(value: number): number {
  return Math.round(value * 100) / 100;
}

const GNU_TIME_BIN =
  process.platform === "linux" && existsSync("/usr/bin/time") ? "/usr/bin/time" : null;
let rssProbeSeq = 0;

function complexHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Parity Fixture Complex</title>
  <style>
    body { font-family: sans-serif; margin: 16px; }
    .hidden-promo { display: none; }
  </style>
</head>
<body>
  <nav aria-label="Primary Navigation">
    <a href="/nav">NAV_CHROME_SHOULD_STRIP</a>
  </nav>
  <aside aria-label="Sidebar">
    <p>ASIDE_CHROME_SHOULD_STRIP</p>
  </aside>
  <main>
    <h1>Order Matrix &amp; Multilingual Catalog</h1>
    <p>Summary for Алматы, Қазақстан — Заказ #42 ready for dispatch.</p>
    <p class="hidden-promo">HIDDEN_PROMO_SHOULD_NOT_APPEAR</p>
    <h2>Regional Inventory</h2>
    <table>
      <thead>
        <tr><th>Order</th><th>City</th><th>Note</th><th>Amount</th></tr>
      </thead>
      <tbody>
        <tr><td>Заказ #42</td><td>Алматы</td><td>Pipe test a | b</td><td>1420.50</td></tr>
        <tr><td>Order #43</td><td>Қазақстан</td><td>Priority</td><td>42</td></tr>
      </tbody>
    </table>
    <ul>
      <li>Warehouse check: Қойма статусы
        <ol>
          <li>Verify barcode</li>
          <li>Confirm weight</li>
        </ol>
      </li>
      <li><input type="checkbox" checked disabled> Sandboxed profile verified</li>
    </ul>
    <pre><code class="language-ts">const sample = "\`\`\`nested-fence-check\`\`\`";
export const orderId = 42;</code></pre>
    <p><a id="details-link" href="/details?item=42">Inspect Order #42</a></p>
    <form id="order-form" aria-label="Order Form">
      <label for="customer-name">Customer Name</label>
      <input id="customer-name" aria-label="Customer Name" type="text" placeholder="Full name">
      <label for="expedite">Expedite Shipping</label>
      <input id="expedite" aria-label="Expedite Shipping" type="checkbox">
      <label for="region">Delivery Region</label>
      <select id="region" aria-label="Delivery Region">
        <option value="almaty">Алматы</option>
        <option value="astana">Астана</option>
        <option value="kz">Қазақстан</option>
      </select>
      <label for="secret-pass">Account Password</label>
      <input id="secret-pass" aria-label="Account Password" type="password" value="${SYNTHETIC_PASSWORD_INITIAL}">
      <button id="apply-btn" type="button">Apply Order</button>
      <input id="hidden-note" type="hidden">
      <input id="redirect-focus" aria-label="Redirect focus" type="text">
    </form>
    <div id="form-status" role="status">idle</div>
    <div id="key-status" role="status">no-key</div>
  </main>
  <footer>
    <p>FOOTER_CHROME_SHOULD_STRIP</p>
  </footer>
  <script>
    const nameEl = document.getElementById("customer-name");
    document.getElementById("redirect-focus").addEventListener("focus", () => nameEl.focus());
    const expEl = document.getElementById("expedite");
    const regEl = document.getElementById("region");
    const statusEl = document.getElementById("form-status");
    const keyEl = document.getElementById("key-status");
    let keyHits = 0;
    nameEl.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        keyHits += 1;
        keyEl.textContent = "enter:" + keyHits;
      }
    });
    document.getElementById("apply-btn").addEventListener("click", () => {
      statusEl.textContent = [
        "name=" + nameEl.value,
        "expedite=" + String(expEl.checked),
        "region=" + regEl.value,
      ].join("|");
    });
  </script>
</body>
</html>`;
}

function iframeChildHtml(): string {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Same Origin Child</title></head>
<body>
  <h3>Embedded Invoice</h3>
  <p>Same-origin iframe text for Заказ #42</p>
  <a id="child-link" href="/details?item=99">Child Frame Link</a>
  <button id="frame-btn" type="button">Frame Confirm</button>
  <span id="frame-state">frame:idle</span>
  <script>
    document.getElementById("frame-btn").addEventListener("click", () => {
      document.getElementById("frame-state").textContent = "frame:confirmed";
    });
  </script>
</body>
</html>`;
}

function widgetFrameHtml(port: number): string {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Cross Origin Widget</title></head>
<body>
  <h3>Widget Remote</h3>
  <button id="widget-btn" type="button">Remote Widget Action</button>
  <script>
    addEventListener("message", (event) => {
      if (event.source !== parent || event.origin !== "http://127.0.0.1:${port}" || event.data !== "advance") return;
      const repeat = location.search === "?step=2";
      history.pushState(null, "", "?step=2");
      parent.postMessage(repeat ? "repeated" : "advanced", event.origin);
    });
  </script>
</body>
</html>`;
}

function visualDprHtml(): string {
  const buttons: string[] = [];
  for (let i = 1; i <= 44; i += 1) {
    buttons.push(`<button id="btn-${i}" class="grid-btn" type="button">Action ${i}</button>`);
  }
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>DPR &amp; Dense Badges Parity</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 8px; font-family: sans-serif; }
    .grid {
      display: grid;
      grid-template-columns: repeat(8, 108px);
      gap: 6px;
      width: 910px;
    }
    .grid-btn {
      height: 30px;
      font-size: 11px;
      padding: 2px 4px;
    }
    #clip-box {
      margin-top: 12px;
      width: 180px;
      height: 52px;
      overflow: hidden;
      border: 1px solid #333;
      position: relative;
    }
    #partially-clipped {
      position: absolute;
      left: 110px;
      top: 8px;
      width: 140px;
      height: 32px;
    }
    #fully-clipped-btn {
      position: absolute;
      left: 420px;
      top: 8px;
      width: 110px;
      height: 32px;
    }
    #scroll-box {
      margin-top: 12px;
      width: 240px;
      height: 60px;
      overflow-y: auto;
      border: 1px solid #666;
    }
    #scroll-inner {
      height: 240px;
    }
  </style>
</head>
<body>
  <main>
    <div class="grid">${buttons.join("")}</div>
    <div id="clip-box">
      <button id="partially-clipped" type="button" aria-label="Partially Clipped Control">Partially Clipped Control</button>
      <button id="fully-clipped-btn" type="button" aria-label="Fully Hidden Overflow">Fully Hidden Overflow</button>
    </div>
    <div id="scroll-box" aria-label="Scrollable Audit Container">
      <div id="scroll-inner">Scrollable content line 1</div>
    </div>
    <input id="visual-secret" type="password" aria-label="Visual Secret" value="${SYNTHETIC_PASSWORD_INITIAL}">
  </main>
</body>
</html>`;
}

function ownerAppHtml(): string {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Owner Borrowed App</title></head>
<body>
  <main>
    <h1>Owner Workspace App</h1>
    <p>Private workspace for Алматы team.</p>
    <button id="owner-action" type="button">Owner Confirm</button>
  </main>
</body>
</html>`;
}

function startParityFixtureServer(): ParityFixtureServer {
  let port = 0;

  const shadowIframeHtml = (): string => `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Shadow and Iframe Parity</title></head>
<body>
  <main>
    <h1>Composite Shadow &amp; Iframes</h1>
    <div id="shadow-host"></div>
    <button id="mutate-btn" type="button">Toggle Banner</button>
    <button id="advance-frame" type="button">Advance frame</button>
    <button id="advance-widget" type="button">Advance widget</button>
    <button id="advance-page" type="button">Advance page</button>
    <span id="route-state">initial</span>
    <div id="dynamic-note" role="status">Banner state: initial</div>
    <iframe id="same-frame" title="Same Origin Frame" src="/iframe-child" width="420" height="140"></iframe>
    <iframe id="xorigin-frame" title="Cross Origin Widget" src="http://widget.example:${port}/widget-frame" width="420" height="140"></iframe>
  </main>
  <script>
    const host = document.getElementById("shadow-host");
    const widget = document.getElementById("xorigin-frame");
    const widgetOrigin = new URL(widget.src).origin;
    const route = document.getElementById("route-state");
    document.getElementById("advance-frame").onclick = () => {
      const child = document.getElementById("same-frame").contentWindow;
      child.history.pushState(null, "", "/iframe-child?step=2");
      route.textContent = "frame advanced";
    };
    document.getElementById("advance-widget").onclick = () => widget.contentWindow.postMessage("advance", widgetOrigin);
    addEventListener("message", (event) => {
      if (event.source !== widget.contentWindow || event.origin !== widgetOrigin) return;
      if (event.data === "advanced") route.textContent = "child advanced";
      if (event.data === "repeated") route.textContent = "child repeated";
    });
    document.getElementById("advance-page").onclick = () => {
      const repeat = location.search === "?step=2";
      history.pushState(null, "", "?step=2");
      route.textContent = repeat ? "page repeated" : "page advanced";
    };
    const root = host.attachShadow({ mode: "open" });
    root.innerHTML = [
      "<h4>Shadow Panel</h4>",
      "<p>Shadow text in Алматы</p>",
      "<button id='shadow-btn' type='button'>Shadow Action</button>",
      "<span id='shadow-state'>shadow:0</span>",
    ].join("");
    let shadowCount = 0;
    root.getElementById("shadow-btn").addEventListener("click", () => {
      shadowCount += 1;
      root.getElementById("shadow-state").textContent = "shadow:" + shadowCount;
    });
    let toggled = false;
    document.getElementById("mutate-btn").addEventListener("click", () => {
      toggled = !toggled;
      document.getElementById("dynamic-note").textContent = toggled
        ? "Banner state: mutated-v2"
        : "Banner state: initial";
    });
  </script>
</body>
</html>`;

  const logsHtml = (): string => `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Logs and Scrubbing Parity</title></head>
<body>
  <main>
    <h1>Diagnostics Stream</h1>
    <button id="trigger-logs" type="button">Trigger Logs</button>
    <p id="logs-ready">pending</p>
  </main>
  <script>
    function emitAll() {
      console.warn("Repeated diagnostic warning");
      console.warn("Repeated diagnostic warning");
      console.error(
        "Request failed with Bearer ${SYNTHETIC_BEARER} at http://127.0.0.1:${port}/api?ok=1&api_key=${SYNTHETIC_API_KEY}"
      );
      fetch("/missing-404?ok=1&api_key=${SYNTHETIC_API_KEY}").catch(() => {});
      setTimeout(() => {
        document.getElementById("logs-ready").textContent = "emitted";
        throw new Error("Synthetic uncaught boom api_key=${SYNTHETIC_API_KEY}");
      }, 20);
    }
    document.getElementById("trigger-logs").addEventListener("click", emitAll);
    window.addEventListener("load", () => {
      setTimeout(emitAll, 20);
    });
  </script>
</body>
</html>`;

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      switch (url.pathname) {
        case "/complex":
          return new Response(complexHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/shadow-iframe":
          return new Response(shadowIframeHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/iframe-child":
          return new Response(iframeChildHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/widget-frame":
          return new Response(widgetFrameHtml(port), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/focus": {
          const markup = `<!doctype html>
            <input aria-label="Fallback" id="fallback" type="unrecognized">
            <input aria-label="Padded" id="padded" type=" text ">
            <input aria-label="Cancel" id="cancel" value="original">
            <textarea aria-label="Move focus" id="move">draft</textarea>
            <input aria-label="Other" id="other" value="unchanged">
            <div id="host"></div>
            <output id="result"></output>
            <output id="events"></output>
            <script>
              const events = document.querySelector("#events");
              for (const field of document.querySelectorAll("#cancel, #move, #other")) {
                for (const type of ["input", "change"]) {
                  field.addEventListener(type, () => { events.textContent += type; });
                }
              }
              document.querySelector("#cancel").addEventListener("beforeinput", event => {
                event.preventDefault();
                events.textContent += "cancel";
              });
              document.querySelector("#move").addEventListener("beforeinput", () => {
                document.querySelector("#other").focus();
                events.textContent += "move";
              });
              const inner = document.createElement("input");
              inner.setAttribute("aria-label", "Inner control");
              document.querySelector("#host").attachShadow({mode:"closed"}).append(inner);
              const fields = [inner, document.querySelector("#fallback"), document.querySelector("#padded")];
              for (const field of fields) {
                field.addEventListener("change", () => {
                  document.querySelector("#result").textContent = fields.map(el => el.value).join("|");
                });
              }
            </script>`;
          return new Response(markup, {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        }
        case "/logs-and-secrets":
          return new Response(logsHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/visual-dpr":
          return new Response(visualDprHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/owner-app":
          return new Response(ownerAppHtml(), {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/protected":
          return new Response("<h1>Protected Localhost Vault</h1>", {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        case "/missing-404":
          return new Response("not found", { status: 404 });
        default:
          return new Response("<h1>Details</h1>", {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
      }
    },
  });

  port = server.port ?? 0;
  return {
    port,
    origin: `http://127.0.0.1:${port}`,
    widgetOrigin: `http://widget.example:${port}`,
    protectedOrigin: `http://localhost:${port}`,
    close: () => {
      server.stop(true);
    },
  };
}

/** Persistent JSON-RPC 2.0 client over stdio for `oxi-browser-use mcp`. */
class McpStdioClient {
  private readonly child: Bun.Subprocess<"pipe", "pipe", "pipe">;
  private readonly decoder = new TextDecoder();
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private buffer = "";
  private nextId = 1;

  constructor(stack: IntegratedStack) {
    this.child = stack.spawn(["mcp"]);
    this.reader = this.child.stdout.getReader();
  }

  async send(method: string, params?: JsonObject): Promise<{ reply: JsonObject; wallMs: number }> {
    const id = this.nextId;
    this.nextId += 1;
    const payload: JsonObject = {
      jsonrpc: "2.0",
      id,
      method,
      ...(params === undefined ? {} : { params }),
    };
    const started = performance.now();
    this.child.stdin.write(`${JSON.stringify(payload)}\n`);
    await this.child.stdin.flush();
    const line = await this.readLine();
    const wallMs = performance.now() - started;
    const parsed: unknown = JSON.parse(line);
    if (!isObject(parsed)) {
      throw new Error(`MCP returned non-object: ${line}`);
    }
    return { reply: parsed, wallMs };
  }

  async callTool(
    name: string,
    args: JsonObject,
  ): Promise<{
    result: JsonObject;
    structured: JsonObject;
    isError: boolean;
    rawLine: string;
    wallMs: number;
  }> {
    const { reply, wallMs } = await this.send("tools/call", { name, arguments: args });
    const rawLine = JSON.stringify(reply);
    if (!isObject(reply.result)) {
      throw new Error(`MCP tool ${name} returned JSON-RPC error: ${rawLine}`);
    }
    const result = reply.result;
    const structured = isObject(result.structuredContent) ? result.structuredContent : {};
    return {
      result,
      structured,
      isError: result.isError === true,
      rawLine,
      wallMs,
    };
  }

  async close(): Promise<{ exitCode: number; maxRssKiB: number }> {
    const procVmHwmKiB = readProcVmHwmKiB(this.child.pid);
    this.child.stdin.end();
    this.reader.releaseLock();
    const exitCode = await this.child.exited;
    const maxRssKiB = procVmHwmKiB ?? toKiBFromResourceUsage(this.child.resourceUsage()?.maxRSS);
    return { exitCode, maxRssKiB };
  }

  private async readLine(): Promise<string> {
    for (;;) {
      const nl = this.buffer.indexOf("\n");
      if (nl !== -1) {
        const line = this.buffer.slice(0, nl).trim();
        this.buffer = this.buffer.slice(nl + 1);
        if (line.length > 0) {
          return line;
        }
        continue;
      }
      const chunk = await this.reader.read();
      if (chunk.done) {
        throw new Error("MCP stdout closed before response arrived");
      }
      this.buffer += this.decoder.decode(chunk.value, { stream: true });
    }
  }
}

async function runRustPageCli(
  stack: IntegratedStack,
  session: OpenedSession,
  args: readonly string[],
  stdinText?: string,
): Promise<CliRunResult> {
  const started = performance.now();
  rssProbeSeq += 1;
  const rssFile = GNU_TIME_BIN !== null ? join(stack.root, `rss-${rssProbeSeq}.txt`) : null;
  const argv =
    GNU_TIME_BIN !== null && rssFile !== null
      ? [GNU_TIME_BIN, "-q", "-o", rssFile, "-f", "%M", stack.binary, "--json", "page", ...args]
      : [stack.binary, "--json", "page", ...args];
  const child = Bun.spawn(argv, {
    env: {
      ...stack.env,
      OXI_BROWSER_USE_CDP_SOCKET: session.socketPath,
      OXI_BROWSER_USE_SESSION_TOKEN: session.token,
    },
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
  });
  if (stdinText !== undefined) {
    child.stdin.write(stdinText);
  }
  child.stdin.end();
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  const wallMs = performance.now() - started;
  let maxRssKiB = toKiBFromResourceUsage(child.resourceUsage()?.maxRSS);
  if (rssFile !== null && existsSync(rssFile)) {
    const raw = readFileSync(rssFile, "utf8").trim();
    const parsed = Number.parseInt(raw, 10);
    if (Number.isFinite(parsed) && parsed > 0) {
      maxRssKiB = parsed;
    }
    rmSync(rssFile, { force: true });
  }
  let json: JsonObject | null = null;
  if (stdout.trim().length > 0) {
    try {
      const parsed: unknown = JSON.parse(stdout);
      if (isObject(parsed)) {
        json = parsed;
      }
    } catch {
      json = null;
    }
  }
  return { exitCode, stdout, stderr, wallMs, maxRssKiB, json };
}

async function measureColdTsExecutorSnapshot(
  stack: IntegratedStack,
  session: OpenedSession,
): Promise<{ wallMs: number; maxRssKiB: number; output: string }> {
  const executorEntry = join(import.meta.dir, "index.ts");
  const started = performance.now();
  rssProbeSeq += 1;
  const rssFile = GNU_TIME_BIN !== null ? join(stack.root, `rss-${rssProbeSeq}.txt`) : null;
  const argv =
    GNU_TIME_BIN !== null && rssFile !== null
      ? [
          GNU_TIME_BIN,
          "-q",
          "-o",
          rssFile,
          "-f",
          "%M",
          process.execPath,
          "run",
          executorEntry,
          "--keep-session",
        ]
      : [process.execPath, "run", executorEntry, "--keep-session"];
  const child = Bun.spawn(argv, {
    env: {
      ...stack.env,
      OXI_BROWSER_USE_CDP_SOCKET: session.socketPath,
      OXI_BROWSER_USE_SESSION_TOKEN: session.token,
      OXI_BROWSER_USE_ARTIFACTS_DIR: join(stack.root, "artifacts"),
    },
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
  });
  const req = JSON.stringify({
    id: "cold-ts-1",
    code: "const s = await snapshot(); return { refCount: s.refCount, chars: s.text.length };",
    timeout_ms: 15_000,
  });
  child.stdin.write(`${req}\n`);
  child.stdin.end();
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
    child.exited,
  ]);
  const wallMs = performance.now() - started;
  let maxRssKiB = toKiBFromResourceUsage(child.resourceUsage()?.maxRSS);
  if (rssFile !== null && existsSync(rssFile)) {
    const raw = readFileSync(rssFile, "utf8").trim();
    const parsed = Number.parseInt(raw, 10);
    if (Number.isFinite(parsed) && parsed > 0) {
      maxRssKiB = parsed;
    }
    rmSync(rssFile, { force: true });
  }
  if (exitCode !== 0) {
    throw new Error(`cold TS executor failed (${exitCode}): ${stderr}\n${stdout}`);
  }
  return { wallMs, maxRssKiB, output: stdout.trim() };
}

function findRefByName(
  refsObj: JsonObject,
  role: string,
  nameSubstring: string,
): string | undefined {
  for (const [refKey, rawTarget] of Object.entries(refsObj)) {
    if (!isObject(rawTarget)) {
      continue;
    }
    if (
      String(rawTarget.role ?? "") === role &&
      String(rawTarget.name ?? "").includes(nameSubstring)
    ) {
      return refKey;
    }
  }
  return undefined;
}

function snapshotButton(refs: JsonObject, name: string, frameUrl: string) {
  const ref = findRefByName(refs, "button", name) ?? "";
  const target = refs[ref];
  if (!isObject(target) || typeof target.backend_dom_node_id !== "number") {
    throw new Error(`Missing backend node for ${name}`);
  }
  expect(target.frame_url).toBe(frameUrl);
  return { ref, node: target.backend_dom_node_id, session: target.session_id };
}

function assertValidPngBytes(bytes: Uint8Array): { width: number; height: number } {
  expect(bytes.length).toBeGreaterThan(24);
  for (let i = 0; i < PNG_MAGIC.length; i += 1) {
    expect(bytes[i]).toBe(PNG_MAGIC[i]);
  }
  return readPngDimensions(bytes);
}

describe.skipIf(process.env.OXI_E2E !== "1")(
  "pure-Rust page engine vs Bun+Playwright executor quality parity (sandboxed Chrome)",
  () => {
    let stack: IntegratedStack;
    let chrome: ChromeProfile;
    let fixtures: ParityFixtureServer;

    const telemetry: ParityTelemetry = {
      coldCliMs: {},
      warmMcpMs: {},
      warmTsMs: {},
      coldTsExecutorMs: 0,
      peakRssKiB: {
        rustColdCliMax: 0,
        rustMcpWarm: 0,
        tsColdExecutor: 0,
        tsHarnessCurrent: 0,
      },
      outputSizes: {
        snapshot: { rustChars: 0, rustTokens: 0, tsChars: 0, tsTokens: 0 },
        markdown: { rustChars: 0, rustTokens: 0, tsChars: 0, tsTokens: 0 },
        cleanHtml: { rustChars: 0, rustTokens: 0, tsChars: 0, tsTokens: 0 },
      },
      matrix: {},
    };

    const trackRustRss = (kib: number): void => {
      if (kib > telemetry.peakRssKiB.rustColdCliMax) {
        telemetry.peakRssKiB.rustColdCliMax = kib;
      }
    };

    beforeAll(async () => {
      fixtures = startParityFixtureServer();
      stack = new IntegratedStack();
      await stack.startDaemon();
      chrome = await stack.addProfile("parity-beta");
    }, LAUNCH_TIMEOUT_MS + 30_000);

    afterAll(async () => {
      telemetry.peakRssKiB.tsHarnessCurrent = currentProcessRssKiB();
      // Emit structured apples-to-apples receipt JSON for CI / operator verification.
      process.stdout.write(`\n[OXI_PAGE_PARITY_TELEMETRY] ${JSON.stringify(telemetry, null, 2)}\n`);
      fixtures?.close();
      await stack?.dispose();
    }, 60_000);

    test("page fill reaches a closed shadow control and browser text fallbacks", async () => {
      const session = await stack.open(chrome, "parity-focus");
      try {
        const nav = await runRustPageCli(stack, session, ["navigate", `${fixtures.origin}/focus`]);
        expect(nav.exitCode).toBe(0);
        const path = join(stack.root, "focus-refs.json");
        const snapshot = await runRustPageCli(stack, session, ["snapshot", "--refs-out", path]);
        expect(snapshot.exitCode).toBe(0);
        const refs = isObject(snapshot.json?.refs) ? snapshot.json.refs : {};
        const inner = findRefByName(refs, "textbox", "Inner control");
        expect(inner).toBeDefined();
        const outcomes: number[] = [];
        for (const [target, value] of [
          [["--ref-id", inner ?? "", "--refs-file", path], "alpha"],
          [["--selector", "#fallback"], "beta"],
          [["--selector", "#padded"], "gamma"],
        ] as const) {
          const fill = await runRustPageCli(stack, session, ["fill", ...target, "--stdin"], value);
          outcomes.push(fill.exitCode);
        }
        const result = await runRustPageCli(stack, session, ["inspect", "--selector", "#result"]);
        expect({ outcomes, values: result.json?.text_preview }).toEqual({
          outcomes: [0, 0, 0],
          values: "alpha|beta|gamma",
        });
        // Check the values as well as the status. No intermediate clear may
        // be visible to the page, including on a canceled explicit deletion.
        const fillField = (selector: string, value: string) =>
          runRustPageCli(stack, session, ["fill", "--selector", selector, "--stdin"], value);
        const status = [
          (await fillField("#cancel", "sample")).exitCode,
          (await fillField("#move", "sample")).exitCode,
          (await fillField("#cancel", "")).exitCode,
        ];
        const values = [];
        for (const selector of ["#cancel", "#move", "#other"]) {
          const probe = await runRustPageCli(stack, session, ["inspect", "--selector", selector]);
          const state = probe.json?.input_state;
          values.push(isObject(state) && state.value);
        }
        const events = await runRustPageCli(stack, session, ["inspect", "--selector", "#events"]);
        expect({
          refused: status.map((code) => code !== 0),
          values,
          events: events.json?.text_preview,
        }).toEqual({
          refused: [true, true, true],
          values: ["original", "draft", "unchanged"],
          events: "cancelmovecancel",
        });
        expect((await fillField("#fallback", "replaced")).exitCode).toBe(0);
        expect((await fillField("#padded", "")).exitCode).toBe(0);
        const after = await runRustPageCli(stack, session, ["inspect", "--selector", "#result"]);
        expect(after.json?.text_preview).toBe("alpha|replaced|");

        // The inline path needs no filesystem destination for either artifact.
        const inline = await runRustPageCli(stack, session, ["snapshot"]);
        expect(inline.exitCode).toBe(0);
        expect(isObject(inline.json?.refs)).toBe(true);
        const shot = await runRustPageCli(stack, session, ["screenshot"]);
        expect(shot.exitCode).toBe(0);
        expect(shot.json?.output_path).toBeNull();
        const image = shot.json?.base64;
        expect(typeof image === "string" && image.startsWith("iVBORw0KGgo")).toBe(true);
      } finally {
        await stack.closeSession(chrome, session);
      }
    }, 90_000);

    test("1. complex table, EN/RU/KK Unicode, code fences, chrome stripping, form actions & blind password refusal", async () => {
      const rustSession = await stack.open(chrome, "parity-rust-complex");
      const tsSession = await stack.open(chrome, "parity-ts-complex");
      const tsExec = await stack.connect(tsSession);
      try {
        const targetUrl = `${fixtures.origin}/complex`;

        // Navigate both sides to the exact same fixture.
        const rustNav = await runRustPageCli(stack, rustSession, ["navigate", targetUrl]);
        expect(rustNav.exitCode).toBe(0);
        expect(rustNav.stdout).not.toContain(rustSession.token);
        expect(rustNav.stderr).not.toContain(rustSession.token);
        expect(rustNav.json?.loaded).toBe(true);
        telemetry.coldCliMs.navigate = roundMs(rustNav.wallMs);
        trackRustRss(rustNav.maxRssKiB);

        const tsPage = await tsExec.ensurePage();
        const tsNavStart = performance.now();
        await tsPage.goto(targetUrl, { waitUntil: "load" });
        await waitForPageLoad(tsPage, { networkIdleMs: 300 });
        telemetry.warmTsMs.navigate = roundMs(performance.now() - tsNavStart);

        // Cold TS executor process RSS & latency comparison on the live page.
        const coldTs = await measureColdTsExecutorSnapshot(stack, rustSession);
        telemetry.coldTsExecutorMs = roundMs(coldTs.wallMs);
        telemetry.peakRssKiB.tsColdExecutor = coldTs.maxRssKiB;

        // Capture Markdown & Clean HTML on BOTH engines.
        const rustMdRes = await runRustPageCli(stack, rustSession, ["markdown"]);
        expect(rustMdRes.exitCode).toBe(0);
        telemetry.coldCliMs.markdown = roundMs(rustMdRes.wallMs);
        trackRustRss(rustMdRes.maxRssKiB);
        const rustMd = String(rustMdRes.json?.markdown ?? "");
        const rustMdTokens = Number(rustMdRes.json?.approx_tokens ?? 0);

        const tsMdStart = performance.now();
        const tsMdRes = await getPageMarkdown(tsPage);
        telemetry.warmTsMs.markdown = roundMs(performance.now() - tsMdStart);
        const tsMd = tsMdRes.markdown;

        telemetry.outputSizes.markdown = {
          rustChars: rustMd.length,
          rustTokens: rustMdTokens,
          tsChars: tsMd.length,
          tsTokens: tsMdRes.approxTokens,
        };

        const requiredMdStrings = [
          "# Order Matrix & Multilingual Catalog",
          "## Regional Inventory",
          "Алматы",
          "Қазақстан",
          "Заказ #42",
          "Қойма статусы",
          "1420.50",
          "nested-fence-check",
          "export const orderId = 42;",
          `${fixtures.origin}/details?item=42`,
          "Verify barcode",
          "Confirm weight",
        ];
        for (const needle of requiredMdStrings) {
          expect(tsMd).toContain(needle);
          expect(rustMd).toContain(needle);
        }
        // Escaped pipe inside GFM table cell.
        expect(tsMd).toContain("a \\| b");
        expect(rustMd).toContain("a \\| b");

        const forbiddenChromeAndSecrets = [
          "NAV_CHROME_SHOULD_STRIP",
          "ASIDE_CHROME_SHOULD_STRIP",
          "FOOTER_CHROME_SHOULD_STRIP",
          "HIDDEN_PROMO_SHOULD_NOT_APPEAR",
          SYNTHETIC_PASSWORD_INITIAL,
        ];
        for (const forbidden of forbiddenChromeAndSecrets) {
          expect(tsMd).not.toContain(forbidden);
          expect(rustMd).not.toContain(forbidden);
        }

        // Clean HTML parity.
        const rustHtmlRes = await runRustPageCli(stack, rustSession, ["clean-html"]);
        expect(rustHtmlRes.exitCode).toBe(0);
        telemetry.coldCliMs.cleanHtml = roundMs(rustHtmlRes.wallMs);
        trackRustRss(rustHtmlRes.maxRssKiB);
        const rustHtml = String(rustHtmlRes.json?.html ?? "");

        const tsHtmlStart = performance.now();
        const tsHtml = await getCleanHTML(tsPage);
        telemetry.warmTsMs.cleanHtml = roundMs(performance.now() - tsHtmlStart);

        telemetry.outputSizes.cleanHtml = {
          rustChars: rustHtml.length,
          rustTokens: Number(rustHtmlRes.json?.approx_tokens ?? 0),
          tsChars: tsHtml.length,
          tsTokens: Math.ceil(tsHtml.length / 4),
        };

        for (const needle of ["Алматы", "Қазақстан", "Заказ #42", "nested-fence-check"]) {
          expect(tsHtml).toContain(needle);
          expect(rustHtml).toContain(needle);
        }
        expect(rustHtml).not.toContain("<script");
        expect(rustHtml).not.toContain("<style");
        expect(rustHtml).not.toContain(SYNTHETIC_PASSWORD_INITIAL);
        expect(tsHtml).not.toContain(SYNTHETIC_PASSWORD_INITIAL);

        // Snapshot + ref-based click / fill / select / press parity.
        const refsPath = join(stack.root, "complex-refs.json");
        const rustSnapRes = await runRustPageCli(stack, rustSession, [
          "snapshot",
          "--refs-out",
          refsPath,
        ]);
        expect(rustSnapRes.exitCode).toBe(0);
        expect(statSync(refsPath).mode & 0o777).toBe(0o600);
        telemetry.coldCliMs.snapshot = roundMs(rustSnapRes.wallMs);
        trackRustRss(rustSnapRes.maxRssKiB);
        const rustSnapText = String(rustSnapRes.json?.text ?? "");
        const rustRefs = isObject(rustSnapRes.json?.refs) ? rustSnapRes.json.refs : {};

        const tsSnapStart = performance.now();
        const tsSnap = await captureAccessibilitySnapshot(tsPage);
        telemetry.warmTsMs.snapshot = roundMs(performance.now() - tsSnapStart);

        telemetry.outputSizes.snapshot = {
          rustChars: rustSnapText.length,
          rustTokens: Number(rustSnapRes.json?.approx_tokens ?? 0),
          tsChars: tsSnap.text.length,
          tsTokens: tsSnap.approxTokens,
        };

        expect(rustSnapText).not.toContain(SYNTHETIC_PASSWORD_INITIAL);
        expect(tsSnap.text).not.toContain(SYNTHETIC_PASSWORD_INITIAL);
        expect(Number(rustSnapRes.json?.ref_count ?? 0)).toBeGreaterThanOrEqual(5);
        expect(tsSnap.refCount).toBeGreaterThanOrEqual(5);

        const rustNameRef = findRefByName(rustRefs, "textbox", "Customer Name");
        const rustCheckRef = findRefByName(rustRefs, "checkbox", "Expedite Shipping");
        const rustSelectRef = findRefByName(rustRefs, "combobox", "Delivery Region");
        const rustApplyRef = findRefByName(rustRefs, "button", "Apply Order");
        const rustPwRef = findRefByName(rustRefs, "textbox", "Account Password");
        expect(rustNameRef).toBeDefined();
        expect(rustCheckRef).toBeDefined();
        expect(rustSelectRef).toBeDefined();
        expect(rustApplyRef).toBeDefined();

        // Execute identical interactive sequence on Rust CLI (using --stdin for fill!).
        const customerName = "Айдар Алматы";
        const rustFill = await runRustPageCli(
          stack,
          rustSession,
          ["fill", "--ref-id", rustNameRef ?? "", "--refs-file", refsPath, "--stdin"],
          customerName,
        );
        expect(rustFill.exitCode).toBe(0);
        expect(rustFill.stdout).not.toContain(customerName);
        telemetry.coldCliMs.fill = roundMs(rustFill.wallMs);
        trackRustRss(rustFill.maxRssKiB);

        const rustPress = await runRustPageCli(stack, rustSession, ["press", "Enter"]);
        expect(rustPress.exitCode).toBe(0);

        const rustCheck = await runRustPageCli(stack, rustSession, [
          "click",
          "--ref-id",
          rustCheckRef ?? "",
          "--refs-file",
          refsPath,
        ]);
        expect(rustCheck.exitCode).toBe(0);

        const rustSelect = await runRustPageCli(stack, rustSession, [
          "select",
          "--ref-id",
          rustSelectRef ?? "",
          "--refs-file",
          refsPath,
          "--value",
          "kz",
        ]);
        expect(rustSelect.exitCode).toBe(0);

        const rustClick = await runRustPageCli(stack, rustSession, [
          "click",
          "--ref-id",
          rustApplyRef ?? "",
          "--refs-file",
          refsPath,
        ]);
        expect(rustClick.exitCode).toBe(0);
        telemetry.coldCliMs.click = roundMs(rustClick.wallMs);
        trackRustRss(rustClick.maxRssKiB);

        // Execute identical interactive sequence on TS Playwright via refToLocator.
        const findTsRef = (role: string, nameSub: string): string => {
          for (const [k, v] of tsSnap.refs.entries()) {
            if (v.role === role && v.name.includes(nameSub)) {
              return k;
            }
          }
          throw new Error(`missing TS ref ${role}/${nameSub}`);
        };
        await refToLocator(tsPage, findTsRef("textbox", "Customer Name"), tsSnap.refs).fill(
          "Айдар Алматы",
        );
        await tsPage.keyboard.press("Enter");
        await refToLocator(tsPage, findTsRef("checkbox", "Expedite Shipping"), tsSnap.refs).click();
        await refToLocator(
          tsPage,
          findTsRef("combobox", "Delivery Region"),
          tsSnap.refs,
        ).selectOption("kz");
        await refToLocator(tsPage, findTsRef("button", "Apply Order"), tsSnap.refs).click();

        // Verify both DOM states mutated identically!
        const rustFormStatus = await runRustPageCli(stack, rustSession, [
          "inspect",
          "--selector",
          "#form-status",
        ]);
        const rustKeyStatus = await runRustPageCli(stack, rustSession, [
          "inspect",
          "--selector",
          "#key-status",
        ]);
        const tsFormStatus = await inspect(tsPage, "#form-status");
        const tsKeyStatus = await inspect(tsPage, "#key-status");
        expect(rustFormStatus.json?.text_preview).toBe("name=Айдар Алматы|expedite=true|region=kz");
        expect(tsFormStatus.textPreview).toBe("name=Айдар Алматы|expedite=true|region=kz");
        expect(rustKeyStatus.json?.text_preview).toBe("enter:1");
        expect(tsKeyStatus.textPreview).toBe("enter:1");

        for (const selector of ["#hidden-note", "#expedite", "#redirect-focus"]) {
          const refused = await runRustPageCli(
            stack,
            rustSession,
            ["fill", "--selector", selector, "--stdin"],
            "unused",
          );
          expect(refused.exitCode).not.toBe(0);
        }
        const unchanged = await runRustPageCli(stack, rustSession, [
          "inspect",
          "--selector",
          "#customer-name",
        ]);
        const customer = unchanged.json?.input_state;
        expect(isObject(customer) && customer.value).toBe(customerName);

        // Blind-credential refusal: pure-Rust `page fill` MUST refuse password inputs cleanly
        // without typing or echoing the attempted secret (both by selector and by ref).
        const pwBySelector = await runRustPageCli(
          stack,
          rustSession,
          ["fill", "--selector", "#secret-pass", "--stdin"],
          SYNTHETIC_PASSWORD_ATTEMPT,
        );
        expect(pwBySelector.exitCode).not.toBe(0);
        expect(pwBySelector.stdout).not.toContain(SYNTHETIC_PASSWORD_ATTEMPT);
        expect(pwBySelector.stderr).not.toContain(SYNTHETIC_PASSWORD_ATTEMPT);
        expect(pwBySelector.stdout).not.toContain(rustSession.token);
        expect(JSON.stringify(pwBySelector.json)).toContain("password");

        if (rustPwRef !== undefined) {
          const pwByRef = await runRustPageCli(
            stack,
            rustSession,
            ["fill", "--ref-id", rustPwRef, "--refs-file", refsPath, "--stdin"],
            SYNTHETIC_PASSWORD_ATTEMPT,
          );
          expect(pwByRef.exitCode).not.toBe(0);
          expect(pwByRef.stdout).not.toContain(SYNTHETIC_PASSWORD_ATTEMPT);
        }

        // Inspect on password input MUST strictly omit value in both Rust & TS!
        const rustPwInspect = await runRustPageCli(stack, rustSession, [
          "inspect",
          "--selector",
          "#secret-pass",
        ]);
        expect(rustPwInspect.exitCode).toBe(0);
        expect(rustPwInspect.stdout).not.toContain(SYNTHETIC_PASSWORD_INITIAL);
        expect(rustPwInspect.stdout).not.toContain(SYNTHETIC_PASSWORD_ATTEMPT);
        const rustPwInputState = isObject(rustPwInspect.json?.input_state)
          ? rustPwInspect.json.input_state
          : {};
        expect(rustPwInputState.is_form_control).toBe(true);
        expect(rustPwInputState.type).toBe("password");
        expect(rustPwInputState.value).toBeUndefined();

        // Each saved ref is resolved by a new CLI process on its own connection.
        const shadowUrl = `${fixtures.origin}/shadow-iframe`;
        const frameNav = await runRustPageCli(stack, rustSession, ["navigate", shadowUrl]);
        expect(frameNav.exitCode).toBe(0);
        const saveRefs = async (path: string) => {
          const snap = await runRustPageCli(stack, rustSession, ["snapshot", "--refs-out", path]);
          expect(snap.exitCode).toBe(0);
          return isObject(snap.json?.refs) ? snap.json.refs : {};
        };
        const inspectSaved = (ref: string, path: string) =>
          runRustPageCli(stack, rustSession, ["inspect", "--ref-id", ref, "--refs-file", path]);
        const frameRefs = join(stack.root, "widget-refs.json");
        const targets = await saveRefs(frameRefs);
        const savedButton = (name: string, baseUrl: string, id: string) => ({
          ...snapshotButton(targets, name, baseUrl),
          name,
          baseUrl,
          id,
          path: frameRefs,
        });
        const main = savedButton("Toggle Banner", shadowUrl, "mutate-btn");
        const frame = savedButton("Frame Confirm", `${fixtures.origin}/iframe-child`, "frame-btn");
        const widget = savedButton(
          "Remote Widget Action",
          `${fixtures.widgetOrigin}/widget-frame`,
          "widget-btn",
        );
        expect(frame.session).toBeUndefined();
        expect(typeof widget.session).toBe("string");

        const expectSaved = async (button: typeof main) => {
          const inspected = await inspectSaved(button.ref, button.path);
          expect(inspected.exitCode).toBe(0);
          expect(inspected.json?.id).toBe(button.id);
        };
        const pushEntry = async (button: typeof main, selector: string, marker: string) => {
          await expectSaved(button);
          const advance = await runRustPageCli(stack, rustSession, [
            "click",
            "--selector",
            selector,
          ]);
          expect(advance.exitCode).toBe(0);
          await waitFor(marker, async () => {
            const route = await runRustPageCli(stack, rustSession, [
              "inspect",
              "--selector",
              "#route-state",
            ]);
            expect(route.exitCode).toBe(0);
            return route.json?.text_preview === marker ? true : undefined;
          });

          const rejected = await inspectSaved(button.ref, button.path);
          expect(rejected.exitCode).toBe(1);
          expect(rejected.json?.error).toEqual({
            code: "host_error",
            message: `target not found: ${STALE_TARGET}`,
          });
          if (button.id !== main.id) {
            await expectSaved(main);
          }

          const path = join(stack.root, `${button.id}-refs.json`);
          const fresh = snapshotButton(
            await saveRefs(path),
            button.name,
            `${button.baseUrl}?step=2`,
          );
          expect(fresh.node).toBe(button.node);
          const next = { ...button, ...fresh, path };
          await expectSaved(next);
          return next;
        };

        // Alternate children so the frame's repeated marker proves a new same-URL push.
        const nextFrame = await pushEntry(frame, "#advance-frame", "frame advanced");
        const nextWidget = await pushEntry(widget, "#advance-widget", "child advanced");
        await pushEntry(nextFrame, "#advance-frame", "frame advanced");
        await pushEntry(nextWidget, "#advance-widget", "child repeated");
        const nextMain = await pushEntry(main, "#advance-page", "page advanced");
        await pushEntry(nextMain, "#advance-page", "page repeated");

        telemetry.matrix.complex_markdown_html_form_password = "pass";
      } finally {
        await tsExec.close({ abnormal: false, reason: "parity_done" });
        const closed = await stack.closeSession(chrome, rustSession);
        await stack.closeSession(chrome, tsSession);
        expect(closed.surviving_tabs).toBe(0);
      }
    }, 90_000);

    test("2. Shadow DOM, same-origin & cross-origin iframes, smart diff, and warm MCP page_* tools", async () => {
      const mcp = new McpStdioClient(stack);
      const tsSession = await stack.open(chrome, "parity-ts-shadow");
      const tsExec = await stack.connect(tsSession);
      let mcpSessionId = "";
      let mcpDigest = "";
      try {
        const { reply: initReply } = await mcp.send("initialize", {
          protocolVersion: "2025-03-26",
        });
        expect(isObject(initReply.result)).toBe(true);

        const { reply: listReply } = await mcp.send("tools/list");
        const listedTools =
          isObject(listReply.result) && Array.isArray(listReply.result.tools)
            ? listReply.result.tools.filter(isObject).map((t) => String(t.name ?? ""))
            : [];
        for (const requiredTool of [
          "page_navigate",
          "page_snapshot",
          "page_markdown",
          "page_clean_html",
          "page_screenshot",
          "page_click",
          "page_fill",
          "page_select",
          "page_press",
          "page_inspect",
          "page_logs",
        ]) {
          expect(listedTools).toContain(requiredTool);
        }

        // Open a session via MCP and drive it strictly by `session_id` (zero token exposure!).
        const opened = await mcp.callTool("session_new", {
          target: stack.target(chrome),
          session_label: "parity-mcp-shadow",
        });
        expect(opened.isError).toBe(false);
        mcpSessionId = String(opened.structured.session_id ?? "");
        mcpDigest = String(opened.structured.recovery_digest ?? "");
        expect(mcpSessionId.length).toBeGreaterThan(0);

        const shadowUrl = `${fixtures.origin}/shadow-iframe`;
        const mcpNav = await mcp.callTool("page_navigate", {
          session_id: mcpSessionId,
          url: shadowUrl,
        });
        expect(mcpNav.isError).toBe(false);
        expect(mcpNav.structured.loaded).toBe(true);
        telemetry.warmMcpMs.navigate = roundMs(mcpNav.wallMs);

        const tsPage = await tsExec.ensurePage();
        await tsPage.goto(shadowUrl, { waitUntil: "load" });
        await waitForPageLoad(tsPage, { networkIdleMs: 300 });

        // Snapshot parity across Shadow DOM + same-origin iframe + cross-origin iframe.
        const mcpSnap1 = await mcp.callTool("page_snapshot", {
          session_id: mcpSessionId,
        });
        expect(mcpSnap1.isError).toBe(false);
        telemetry.warmMcpMs.snapshot = roundMs(mcpSnap1.wallMs);
        const mcpSnapText = String(mcpSnap1.structured.text ?? "");
        const mcpRefs = isObject(mcpSnap1.structured.refs) ? mcpSnap1.structured.refs : {};

        const tsSnap1 = await captureAccessibilitySnapshot(tsPage);
        expect(mcpSnapText).toContain("Shadow Action");
        expect(tsSnap1.text).toContain("Shadow Action");
        expect(Number(mcpSnap1.structured.shadow_element_count ?? 0)).toBeGreaterThanOrEqual(1);
        expect(tsSnap1.shadowElementCount).toBeGreaterThanOrEqual(1);
        // Same-origin iframe stitched on BOTH engines; pure-Rust strictly matches or beats TS
        // by also stitching the cross-origin OOPIF (`widget.example`).
        expect(mcpSnapText).toContain("Child Frame Link");
        expect(mcpSnapText).toContain("Frame Confirm");
        expect(mcpSnapText).toContain("Remote Widget Action");
        expect(tsSnap1.text).toContain("Child Frame Link");
        expect(tsSnap1.text).toContain("Frame Confirm");
        const rustFrameCount = Number(mcpSnap1.structured.frame_count ?? 0);
        expect(tsSnap1.frameCount).toBeGreaterThanOrEqual(2);
        expect(rustFrameCount).toBeGreaterThanOrEqual(tsSnap1.frameCount);
        expect(rustFrameCount).toBeGreaterThanOrEqual(3);

        // Click Shadow DOM button & same-origin iframe button via cached MCP refs!
        const shadowBtnRef = findRefByName(mcpRefs, "button", "Shadow Action");
        const frameBtnRef = findRefByName(mcpRefs, "button", "Frame Confirm");
        const mutateBtnRef = findRefByName(mcpRefs, "button", "Toggle Banner");
        expect(shadowBtnRef).toBeDefined();
        expect(frameBtnRef).toBeDefined();
        expect(mutateBtnRef).toBeDefined();

        const mcpClickShadow = await mcp.callTool("page_click", {
          session_id: mcpSessionId,
          ref_id: shadowBtnRef ?? "",
        });
        expect(mcpClickShadow.isError).toBe(false);
        telemetry.warmMcpMs.click = roundMs(mcpClickShadow.wallMs);

        const mcpClickFrame = await mcp.callTool("page_click", {
          session_id: mcpSessionId,
          ref_id: frameBtnRef ?? "",
        });
        expect(mcpClickFrame.isError).toBe(false);

        // Verify Shadow DOM and iframe click actually mutated state.
        const mcpAfterClicks = await mcp.callTool("page_snapshot", {
          session_id: mcpSessionId,
        });
        expect(String(mcpAfterClicks.structured.text ?? "")).toContain("shadow:1");
        expect(String(mcpAfterClicks.structured.text ?? "")).toContain("frame:confirmed");

        // Smart diff parity: identical snapshot => "unchanged"; mutated => compact "diff".
        const mcpUnchanged = await mcp.callTool("page_snapshot", {
          session_id: mcpSessionId,
          diff_previous: true,
        });
        expect(mcpUnchanged.isError).toBe(false);
        expect(isObject(mcpUnchanged.structured.diff) && mcpUnchanged.structured.diff.kind).toBe(
          "unchanged",
        );
        const tsUnchanged = await captureAccessibilitySnapshot(tsPage, {
          previousSnapshot: tsSnap1.fullText,
        });
        expect(tsUnchanged.diff?.kind).toBe("unchanged");

        // Trigger single DOM mutation on both pages.
        const mcpMutate = await mcp.callTool("page_click", {
          session_id: mcpSessionId,
          ref_id: mutateBtnRef ?? "",
        });
        expect(mcpMutate.isError).toBe(false);
        await tsPage.locator("#mutate-btn").click();

        const mcpDiff = await mcp.callTool("page_snapshot", {
          session_id: mcpSessionId,
          diff_previous: true,
        });
        expect(isObject(mcpDiff.structured.diff) && mcpDiff.structured.diff.kind).toBe("diff");
        expect(String(mcpDiff.structured.text ?? "")).toContain("mutated-v2");
        const tsDiff = await captureAccessibilitySnapshot(tsPage, {
          previousSnapshot: tsSnap1.fullText,
        });
        expect(tsDiff.diff?.kind).toBe("diff");
        expect(tsDiff.text).toContain("mutated-v2");

        // Shadow DOM piercing in Markdown & Clean HTML (including `--no-shadow` opt-out).
        const mcpMd = await mcp.callTool("page_markdown", { session_id: mcpSessionId });
        expect(mcpMd.isError).toBe(false);
        telemetry.warmMcpMs.markdown = roundMs(mcpMd.wallMs);
        expect(String(mcpMd.structured.markdown ?? "")).toContain("Shadow Panel");
        expect(String(mcpMd.structured.markdown ?? "")).toContain("Shadow text in Алматы");

        const tsMd = await getPageMarkdown(tsPage);
        expect(tsMd.markdown).toContain("Shadow Panel");
        expect(tsMd.markdown).toContain("Shadow text in Алматы");

        const mcpHtmlNoShadow = await mcp.callTool("page_clean_html", {
          session_id: mcpSessionId,
          pierce_shadow_dom: false,
        });
        expect(mcpHtmlNoShadow.isError).toBe(false);
        expect(String(mcpHtmlNoShadow.structured.html ?? "")).not.toContain("Shadow Panel");

        // Keep the same DOM nodes across all history changes. A missing node
        // must not be the reason a stale reference is refused.
        const inspectRef = (ref: string) =>
          mcp.callTool("page_inspect", { session_id: mcpSessionId, ref_id: ref });
        const advance = async (selector: string, marker: string) => {
          const click = await mcp.callTool("page_click", { session_id: mcpSessionId, selector });
          expect(click.isError).toBe(false);
          await waitFor(marker, async () => {
            const status = await mcp.callTool("page_inspect", {
              session_id: mcpSessionId,
              selector: "#route-state",
            });
            return status.structured.text_preview === marker ? true : undefined;
          });
        };
        const readButtons = async (widgetUrl: string, frameUrl: string, pageUrl = shadowUrl) => {
          const snap = await mcp.callTool("page_snapshot", { session_id: mcpSessionId });
          expect(snap.isError).toBe(false);
          const refs = isObject(snap.structured.refs) ? snap.structured.refs : {};
          const main = snapshotButton(refs, "Toggle Banner", pageUrl);
          const frame = snapshotButton(refs, "Frame Confirm", frameUrl);
          const widget = snapshotButton(refs, "Remote Widget Action", widgetUrl);
          expect(frame.session).toBeUndefined();
          expect(typeof widget.session).toBe("string");
          expect((await inspectRef(main.ref)).structured.id).toBe("mutate-btn");
          expect((await inspectRef(frame.ref)).structured.id).toBe("frame-btn");
          expect((await inspectRef(widget.ref)).structured.id).toBe("widget-btn");
          return { main, frame, widget };
        };
        const widgetUrl = `${fixtures.widgetOrigin}/widget-frame`;
        const frameUrl = `${fixtures.origin}/iframe-child`;
        const nextWidget = `${widgetUrl}?step=2`;
        const nextFrame = `${frameUrl}?step=2`;
        const initial = await readButtons(widgetUrl, frameUrl);
        await advance("#advance-widget", "child advanced");
        const oldChild = await inspectRef(initial.widget.ref);
        expect((await inspectRef(initial.main.ref)).structured.id).toBe("mutate-btn");
        const current = await readButtons(nextWidget, frameUrl);
        expect(current.widget.node).toBe(initial.widget.node);

        // A second push creates a new history entry at the very same widget URL.
        await advance("#advance-widget", "child repeated");
        const oldRepeat = await inspectRef(current.widget.ref);
        expect((await inspectRef(current.main.ref)).structured.id).toBe("mutate-btn");
        const repeated = await readButtons(nextWidget, frameUrl);
        expect(repeated.widget.node).toBe(current.widget.node);

        await advance("#advance-frame", "frame advanced");
        const oldFrame = await inspectRef(repeated.frame.ref);
        expect((await inspectRef(repeated.main.ref)).structured.id).toBe("mutate-btn");
        const advanced = await readButtons(nextWidget, nextFrame);
        expect(advanced.frame.node).toBe(repeated.frame.node);

        await advance("#advance-page", "page advanced");
        const oldMain = await inspectRef(advanced.main.ref);
        const refreshed = await readButtons(nextWidget, nextFrame, `${shadowUrl}?step=2`);
        expect(refreshed.main.node).toBe(advanced.main.node);
        expect({
          changedUrl: oldChild.isError,
          sameUrl: oldRepeat.isError,
          sameProcess: oldFrame.isError,
          main: oldMain.isError,
        }).toEqual({ changedUrl: true, sameUrl: true, sameProcess: true, main: true });
        for (const stale of [oldChild, oldRepeat, oldFrame]) {
          expect(stale.structured).toEqual({ error_code: "target_not_found", error: STALE_TARGET });
        }
        expect(oldMain.structured).toEqual({
          error_code: "target_not_found",
          error: "stale snapshot after navigation (capture a fresh snapshot)",
        });

        // Navigate to logs fixture on the SAME warm MCP session and TS page to compare live logs.
        const logsUrl = `${fixtures.origin}/logs-and-secrets`;
        await mcp.callTool("page_navigate", { session_id: mcpSessionId, url: logsUrl });
        await tsPage.goto(logsUrl, { waitUntil: "load" });
        await waitFor("logs emitted on TS page", async () =>
          (await tsPage.locator("#logs-ready").innerText()) === "emitted" ? true : undefined,
        );
        await Bun.sleep(150);

        const mcpLogsRes = await mcp.callTool("page_logs", {
          session_id: mcpSessionId,
          fold_consecutive: true,
        });
        expect(mcpLogsRes.isError).toBe(false);
        telemetry.warmMcpMs.logs = roundMs(mcpLogsRes.wallMs);
        const mcpEntries = Array.isArray(mcpLogsRes.structured.entries)
          ? mcpLogsRes.structured.entries.filter(isObject)
          : [];

        const tsLogs = getLatestLogs(tsExec, { foldConsecutive: true });

        // Both engines capture console warn/error, pageerror, and 404 network error.
        const mcpSources = new Set(mcpEntries.map((e) => String(e.source ?? "")));
        const tsSources = new Set(tsLogs.map((e) => e.source));
        for (const requiredSource of ["console", "pageerror", "network"] as const) {
          expect(tsSources.has(requiredSource)).toBe(true);
          expect(mcpSources.has(requiredSource)).toBe(true);
        }

        // Consecutive warning folding works on both engines.
        const mcpFoldedWarn = mcpEntries.find(
          (e) =>
            e.source === "console" &&
            e.level === "warn" &&
            String(e.text ?? "").includes("Repeated diagnostic warning"),
        );
        const tsFoldedWarn = tsLogs.find(
          (e) =>
            e.source === "console" &&
            e.level === "warn" &&
            e.text.includes("Repeated diagnostic warning"),
        );
        expect(Number(mcpFoldedWarn?.count ?? 0)).toBeGreaterThanOrEqual(2);
        expect(tsFoldedWarn?.count ?? 0).toBeGreaterThanOrEqual(2);

        // Precision scrubbing: Bearer token and api_key redacted, benign `ok=1` preserved!
        const mcpLogsSerialized = JSON.stringify(mcpEntries);
        const tsLogsSerialized = JSON.stringify(tsLogs);
        for (const secret of [SYNTHETIC_BEARER, SYNTHETIC_API_KEY]) {
          expect(mcpLogsSerialized).not.toContain(secret);
          expect(tsLogsSerialized).not.toContain(secret);
        }
        expect(mcpLogsSerialized).toContain("ok=1");
        expect(tsLogsSerialized).toContain("ok=1");
        expect(mcpLogsSerialized).toContain("[REDACTED]");
        expect(tsLogsSerialized).toContain("[REDACTED]");

        const reload = await mcp.callTool("page_navigate", {
          session_id: mcpSessionId,
          url: shadowUrl,
        });
        expect(reload.isError).toBe(false);
        const stale = await mcp.callTool("page_inspect", {
          session_id: mcpSessionId,
          ref_id: shadowBtnRef ?? "",
        });
        expect(stale.isError).toBe(true);
        expect(JSON.stringify(stale.structured)).toContain("fresh snapshot");

        // Close MCP session cleanly and confirm zero leaked sessions.
        const closed = await mcp.callTool("session_close", {
          target: stack.target(chrome),
          session_id: mcpSessionId,
          recovery_digest: mcpDigest,
        });
        expect(closed.isError).toBe(false);
        mcpSessionId = "";
        expect(closed.structured.surviving_tabs).toBe(0);

        telemetry.matrix.shadow_iframes_diff_mcp_logs = "pass";
      } finally {
        if (mcpSessionId.length > 0 && mcpDigest.length > 0) {
          await mcp
            .callTool("session_close", {
              target: stack.target(chrome),
              session_id: mcpSessionId,
              recovery_digest: mcpDigest,
            })
            .catch(() => undefined);
        }
        const mcpExit = await mcp.close();
        telemetry.peakRssKiB.rustMcpWarm = mcpExit.maxRssKiB;
        await tsExec.close({ abnormal: false, reason: "parity_done" });
        await stack.closeSession(chrome, tsSession);
      }
    }, 90_000);

    test("3. DPR 2.0 screenshots, 44-button accessibility badges (0 clipped), overflow clipping & inspect parity", async () => {
      const rustSession = await stack.open(chrome, "parity-rust-visual");
      const tsSession = await stack.open(chrome, "parity-ts-visual");
      const tsExec = await stack.connect(tsSession);
      try {
        const visualUrl = `${fixtures.origin}/visual-dpr`;
        const nav = await runRustPageCli(stack, rustSession, ["navigate", visualUrl]);
        expect(nav.exitCode).toBe(0);

        const tsPage = await tsExec.ensurePage();
        await tsPage.goto(visualUrl, { waitUntil: "load" });
        await waitForPageLoad(tsPage, { networkIdleMs: 250 });

        // Capture clean DPR 2.0 screenshot on Rust CLI (--out 0600 file).
        const rustCleanPath = join(stack.root, "rust-clean-dpr2.png");
        const rustCleanRes = await runRustPageCli(stack, rustSession, [
          "screenshot",
          "--out",
          rustCleanPath,
          "--width",
          "960",
          "--height",
          "680",
          "--dpr",
          "2",
        ]);
        expect(rustCleanRes.exitCode).toBe(0);
        expect(statSync(rustCleanPath).mode & 0o777).toBe(0o600);
        telemetry.coldCliMs.screenshotClean = roundMs(rustCleanRes.wallMs);
        trackRustRss(rustCleanRes.maxRssKiB);
        const rustCleanDims = assertValidPngBytes(readFileSync(rustCleanPath));
        expect(rustCleanDims.width).toBe(1920);
        expect(rustCleanDims.height).toBe(1360);
        expect(Number(rustCleanRes.json?.dpr ?? 0)).toBe(2);

        // Capture clean DPR 2.0 screenshot on TS executor via CDP device metrics override.
        const tsCdp = await tsPage.context().newCDPSession(tsPage);
        await tsCdp.send("Emulation.setDeviceMetricsOverride", {
          width: 960,
          height: 680,
          deviceScaleFactor: 2,
          mobile: false,
        });
        const tsCleanStart = performance.now();
        const tsCleanShot = await captureCleanScreenshot(tsPage);
        telemetry.warmTsMs.screenshotClean = roundMs(performance.now() - tsCleanStart);
        const tsCleanDims = assertValidPngBytes(tsCleanShot.buffer);
        expect(tsCleanDims.width).toBe(1920);
        expect(tsCleanDims.height).toBe(1360);

        // Capture accessibility-labeled screenshot on dense 44-button fixture (both engines).
        const rustLabeledPath = join(stack.root, "rust-labeled-dpr2.png");
        const rustLabeledRes = await runRustPageCli(stack, rustSession, [
          "screenshot",
          "--out",
          rustLabeledPath,
          "--labels",
          "--max-labels",
          "100",
          "--width",
          "960",
          "--height",
          "680",
          "--dpr",
          "2",
        ]);
        expect(rustLabeledRes.exitCode).toBe(0);
        expect(statSync(rustLabeledPath).mode & 0o777).toBe(0o600);
        telemetry.coldCliMs.screenshotLabeled = roundMs(rustLabeledRes.wallMs);
        trackRustRss(rustLabeledRes.maxRssKiB);
        const rustLabeledDims = assertValidPngBytes(readFileSync(rustLabeledPath));
        expect(rustLabeledDims.width).toBe(1920);
        expect(rustLabeledDims.height).toBe(1360);

        const tsLabeledStart = performance.now();
        const tsLabeledShot = await screenshotWithAccessibilityLabels(tsPage, {
          maxLabels: 100,
        });
        telemetry.warmTsMs.screenshotLabeled = roundMs(performance.now() - tsLabeledStart);
        await tsCdp.send("Emulation.clearDeviceMetricsOverride");

        const rustBadgeCount = Number(rustLabeledRes.json?.badge_count ?? 0);
        const rustClippedBadges = Number(rustLabeledRes.json?.clipped_badge_count ?? -1);
        const rustClippedSkipped = Number(rustLabeledRes.json?.clipped_skipped ?? 0);
        expect(rustBadgeCount).toBeGreaterThanOrEqual(44);
        expect(tsLabeledShot.badges.length).toBeGreaterThanOrEqual(44);
        expect(rustClippedBadges).toBe(0);
        expect(tsLabeledShot.clippedBadgeCount).toBe(0);
        expect(rustClippedSkipped).toBeGreaterThanOrEqual(1);
        expect(tsLabeledShot.skippedOffscreenCount).toBeGreaterThanOrEqual(1);

        // Confirm overlay DOM was cleaned up and DPR was restored after Rust screenshot.
        const rustOverlayCheck = await runRustPageCli(stack, rustSession, [
          "inspect",
          "--selector",
          "[data-oxi-a11y-overlay]",
        ]);
        expect(rustOverlayCheck.exitCode).not.toBe(0);

        const rustAfterDprExec = await stack.connect(rustSession);
        try {
          const rustAfterPage = await rustAfterDprExec.ensurePage();
          const restoredDpr = await rustAfterPage.evaluate(() => window.devicePixelRatio);
          expect(restoredDpr).toBe(1);
        } finally {
          await rustAfterDprExec.close({ abnormal: false, reason: "dpr_check_done" });
        }

        // Inspect parity: ancestor clipping, scroll overflow, ARIA, bounding box, and secret omission.
        const rustClippedInspect = await runRustPageCli(stack, rustSession, [
          "inspect",
          "--selector",
          "#partially-clipped",
        ]);
        expect(rustClippedInspect.exitCode).toBe(0);
        const tsClippedInspect = await inspect(tsPage, "#partially-clipped");
        expect(rustClippedInspect.json?.tag_name).toBe(tsClippedInspect.tagName);
        expect(rustClippedInspect.json?.id).toBe(tsClippedInspect.id);
        expect(rustClippedInspect.json?.clipped_by_ancestors).toBe(true);
        expect(tsClippedInspect.clippedByAncestors).toBe(true);
        expect(rustClippedInspect.json?.viewport_visible).toBe(tsClippedInspect.viewportVisible);
        const rustAria = isObject(rustClippedInspect.json?.aria)
          ? rustClippedInspect.json.aria
          : {};
        expect(rustAria.label).toBe("Partially Clipped Control");
        expect(tsClippedInspect.aria.label).toBe("Partially Clipped Control");
        const rustBox = isObject(rustClippedInspect.json?.bounding_box)
          ? rustClippedInspect.json.bounding_box
          : {};
        expect(
          Math.abs(Number(rustBox.width ?? 0) - tsClippedInspect.boundingBox.width),
        ).toBeLessThanOrEqual(2);
        expect(
          Math.abs(Number(rustBox.height ?? 0) - tsClippedInspect.boundingBox.height),
        ).toBeLessThanOrEqual(2);

        const rustScrollInspect = await runRustPageCli(stack, rustSession, [
          "inspect",
          "--selector",
          "#scroll-box",
        ]);
        expect(rustScrollInspect.exitCode).toBe(0);
        const tsScrollInspect = await inspect(tsPage, "#scroll-box");
        const rustScroll = isObject(rustScrollInspect.json?.scroll)
          ? rustScrollInspect.json.scroll
          : {};
        expect(rustScroll.has_vertical_overflow).toBe(true);
        expect(tsScrollInspect.scroll.hasVerticalOverflow).toBe(true);

        // Password input value omitted on inspect.
        const rustVisualPw = await runRustPageCli(stack, rustSession, [
          "inspect",
          "--selector",
          "#visual-secret",
        ]);
        expect(rustVisualPw.exitCode).toBe(0);
        expect(rustVisualPw.stdout).not.toContain(SYNTHETIC_PASSWORD_INITIAL);

        telemetry.matrix.visual_dpr_badges_inspect = "pass";
      } finally {
        await tsExec.close({ abnormal: false, reason: "parity_done" });
        await stack.closeSession(chrome, rustSession);
        await stack.closeSession(chrome, tsSession);
      }
    }, 90_000);

    test("4. owner-borrowed tab vs agent tab isolation and protected/restricted URL refusal", async () => {
      // 1. Agent tab refuses protected domain (`localhost`) and restricted scheme (`chrome://`).
      const agentSession = await stack.open(chrome, "parity-rust-policy");
      try {
        for (const blockedUrl of [`${fixtures.protectedOrigin}/protected`, "chrome://settings"]) {
          const refused = await runRustPageCli(stack, agentSession, ["navigate", blockedUrl]);
          expect(refused.exitCode).not.toBe(0);
          const errObj = isObject(refused.json?.error) ? refused.json.error : {};
          expect(errObj.code).toBe("protected_domain");
        }
      } finally {
        await stack.closeSession(chrome, agentSession);
      }

      // 2. Owner-borrowed tab: Rust `page` inspects same-origin content, fails closed on
      //    off-origin/protected navigation, and preserves the owner's tab on disconnect + detach.
      await chrome.withPopup(async (popup) => {
        const toggle = popup.locator("#allow-owner-tabs");
        if (!(await toggle.isChecked())) {
          await toggle.check();
          await waitFor("owner tabs toggle checked", async () =>
            (await toggle.isChecked()) ? true : undefined,
          );
        }
      });

      const ownerPage = await chrome.context.newPage();
      try {
        const ownerUrl = `${fixtures.widgetOrigin}/owner-app`;
        await ownerPage.goto(ownerUrl, { waitUntil: "load" });
        const ownerTab = (await chrome.tabs()).find(({ url }) => url === ownerUrl);
        const ownerTabId = ownerTab?.id ?? 0;
        expect(ownerTabId).toBeGreaterThan(0);

        const leaseReply = await stack.cli(
          "session",
          "attach-owner-tab",
          "--cdp",
          "--origin",
          fixtures.widgetOrigin,
          "--url-prefix",
          "/owner-app",
          "--purpose",
          "Parity owner-tab check",
          "--ttl",
          "60",
          ...stack.targetArgs(chrome),
        );
        expect(isObject(leaseReply.cdp)).toBe(true);
        const leaseId = String(leaseReply.lease_id ?? "");
        const leaseDigest = String(leaseReply.recovery_digest ?? "");
        const borrowedSession: OpenedSession = {
          sessionId: String(leaseReply.session_id ?? ""),
          digest: leaseDigest,
          socketPath: isObject(leaseReply.cdp) ? String(leaseReply.cdp.socket_path ?? "") : "",
          token: isObject(leaseReply.cdp)
            ? String(leaseReply.cdp.path ?? "").replace("/session/", "")
            : "",
        };

        try {
          // Same-origin snapshot & markdown succeed cleanly on borrowed owner tab.
          const borrowedSnap = await runRustPageCli(stack, borrowedSession, ["snapshot"]);
          expect(borrowedSnap.exitCode).toBe(0);
          expect(String(borrowedSnap.json?.text ?? "")).toContain("Owner Confirm");

          const borrowedMd = await runRustPageCli(stack, borrowedSession, ["markdown"]);
          expect(borrowedMd.exitCode).toBe(0);
          expect(String(borrowedMd.json?.markdown ?? "")).toContain("Owner Workspace App");
          expect(String(borrowedMd.json?.markdown ?? "")).toContain("Алматы");

          // Off-origin navigation AND protected-domain navigation fail closed on borrowed tab!
          for (const forbidden of [
            `${fixtures.origin}/complex`,
            `${fixtures.protectedOrigin}/protected`,
            "chrome://settings",
          ]) {
            const blocked = await runRustPageCli(stack, borrowedSession, ["navigate", forbidden]);
            expect(blocked.exitCode).not.toBe(0);
          }
        } finally {
          await stack.cli(
            "session",
            "detach",
            leaseId,
            "--digest",
            leaseDigest,
            ...stack.targetArgs(chrome),
          );
        }

        // Owner's tab is strictly preserved (never closed!) after Rust CLI + detach.
        const surviving = (await chrome.tabs()).find(({ id }) => id === ownerTabId);
        expect(surviving).toBeDefined();
        expect(surviving?.url).toBe(ownerUrl);
        telemetry.matrix.owner_borrowed_and_policy_boundaries = "pass";
      } finally {
        await ownerPage.close();
      }
    }, 90_000);
  },
);
