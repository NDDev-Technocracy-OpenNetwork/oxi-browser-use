// SPDX-License-Identifier: Apache-2.0

import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createConnection, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type Browser,
  type BrowserContext,
  type CDPSession,
  type ConnectOverCDPTransport,
  type ConsoleMessage,
  chromium,
  type Page,
  type Request,
  type Response,
} from "playwright-core";
import {
  assertSandboxedChromiumLaunch,
  resolveContainedArtifactPath,
  scrubSensitiveText,
  validateSessionToken,
  validateUnixSocketPath,
} from "./security.ts";

const WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_MESSAGE_BYTES = 64 * 1024 * 1024;
const DEFAULT_LOG_CAPACITY = 500;
const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;

export type SupportedSandboxChannel = "chrome-beta" | "chrome" | "chromium" | "msedge";

export interface UnixCdpConnectOptions {
  /** Absolute path to the session-scoped `cdp.sock` Unix domain socket. */
  readonly socketPath: string;
  /** Unguessable 128-bit per-session token for `/session/<token>`. */
  readonly sessionToken: string;
  /** Optional custom HTTP upgrade path (defaults to `/session/<sessionToken>`). */
  readonly requestPath?: string;
  /** Contained artifact output root directory for screenshots and downloads. */
  readonly artifactsDir: string;
  /** Handshake & CDP connect timeout in milliseconds (default 15_000). */
  readonly timeoutMs?: number;
  /** Optional bridge handler for `releasePage()` and `handoff()` host RPCs. */
  readonly bridge?: SessionBridge;
}

export interface UrlCdpConnectOptions {
  /** Loopback `ws://` or `http://` CDP endpoint URL. */
  readonly endpointUrl: string;
  /** Contained artifact output root directory for screenshots and downloads. */
  readonly artifactsDir: string;
  /** Connect timeout in milliseconds (default 15_000). */
  readonly timeoutMs?: number;
  /** Optional bridge handler for `releasePage()` and `handoff()` host RPCs. */
  readonly bridge?: SessionBridge;
}

export interface IsolatedLaunchOptions {
  /** Run headless (defaults to `true`). */
  readonly headless?: boolean;
  /** Explicit browser channel (`chrome-beta`, `chrome`, `chromium`, `msedge`). */
  readonly channel?: SupportedSandboxChannel;
  /** Explicit browser binary path. */
  readonly executablePath?: string;
  /** Auto-probe sandbox-capable channels if bundled Chromium cannot run under AppArmor. */
  readonly autoDetectChannel?: boolean;
  /** Additional safe Chromium launch arguments (sandbox-weakening flags are rejected). */
  readonly args?: readonly string[];
  /** Launch timeout per browser candidate in milliseconds (default 12_000). */
  readonly launchTimeoutMs?: number;
  /** Optional explicit artifact directory (otherwise a fresh temp directory is created and cleaned up). */
  readonly artifactsDir?: string;
  /** Viewport preset for the initial isolated context. */
  readonly viewport?: { readonly width: number; readonly height: number };
  /** Device pixel ratio for the initial isolated context. */
  readonly deviceScaleFactor?: number;
  /** Optional bridge handler for `releasePage()` and `handoff()` host RPCs. */
  readonly bridge?: SessionBridge;
}

export interface ReleasePageRequest {
  readonly targetUrl?: string;
  readonly reason?: string;
  readonly keepTabOpen: boolean;
}

export interface ReleasePageResult {
  readonly released: boolean;
  readonly keepTabOpen: boolean;
  readonly reason?: string;
}

export interface HandoffRequest {
  readonly reason: string;
  readonly instructions?: string;
  readonly targetUrl?: string;
  readonly timeoutMs: number;
  readonly notifyOwner: boolean;
}

export interface HandoffResult {
  readonly status: "resumed" | "timeout" | "cancelled" | "requested";
  readonly reason: string;
  readonly elapsedMs: number;
}

export interface SessionBridge {
  releasePage(request: ReleasePageRequest): Promise<ReleasePageResult>;
  handoff(request: HandoffRequest): Promise<HandoffResult>;
}

export interface CapturedPageLog {
  readonly timestampMs: number;
  readonly pageUrl: string;
  readonly source: "console" | "pageerror" | "network";
  readonly level: "debug" | "log" | "info" | "warn" | "error";
  readonly text: string;
}

export interface IsolatedBrowserHandle {
  readonly browser: Browser;
  readonly context: BrowserContext;
  readonly page: Page;
  readonly channelUsed: string;
  readonly tempRootDir: string;
  readonly session: ExecutorSession;
  close(): Promise<void>;
}

function parseHttpUpgradeResponse(headerText: string, expectedAccept: string): void {
  const lines = headerText.split("\r\n");
  const statusLine = lines[0] ?? "";
  if (!statusLine.startsWith("HTTP/1.1 101")) {
    throw new Error(`CDP WebSocket upgrade failed: ${statusLine || "empty HTTP response"}`);
  }
  const headers = new Map<string, string>();
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line === undefined || line.length === 0) {
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) {
      continue;
    }
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    headers.set(name, value);
  }
  const upgrade = headers.get("upgrade")?.toLowerCase();
  const accept = headers.get("sec-websocket-accept");
  if (upgrade !== "websocket") {
    throw new Error(`unexpected Upgrade header in CDP handshake: "${upgrade ?? ""}"`);
  }
  if (accept !== expectedAccept) {
    throw new Error("invalid Sec-WebSocket-Accept header in CDP handshake");
  }
}

function encodeClientWebSocketFrame(opcode: number, payload: Buffer): Buffer {
  const maskKey = randomBytes(4);
  const len = payload.length;
  let headerLength = 2 + 4;
  if (len >= 126 && len < 65_536) {
    headerLength += 2;
  } else if (len >= 65_536) {
    headerLength += 8;
  }
  const frame = Buffer.allocUnsafe(headerLength + len);
  frame[0] = 0x80 | (opcode & 0x0f);
  let offset = 2;
  if (len < 126) {
    frame[1] = 0x80 | len;
  } else if (len < 65_536) {
    frame[1] = 0x80 | 126;
    frame.writeUInt16BE(len, 2);
    offset = 4;
  } else {
    frame[1] = 0x80 | 127;
    frame.writeBigUInt64BE(BigInt(len), 2);
    offset = 10;
  }
  maskKey.copy(frame, offset);
  offset += 4;
  for (let i = 0; i < len; i += 1) {
    const byte = payload[i] ?? 0;
    const maskByte = maskKey[i & 3] ?? 0;
    frame[offset + i] = byte ^ maskByte;
  }
  return frame;
}

/**
 * RFC 6455 WebSocket client running directly over a Unix domain socket (`AF_UNIX`)
 * implementing Playwright's `ConnectOverCDPTransport`.
 *
 * Never sends an HTTP `Origin` header and requires zero loopback TCP listeners.
 */
export class UnixCdpWebSocketTransport implements ConnectOverCDPTransport {
  private readonly socketPath: string;
  private readonly requestPath: string;
  private socket: Socket | null = null;
  private upgraded = false;
  private closed = false;
  private receiveBuffer: Buffer = Buffer.alloc(0);
  private fragmentedChunks: Buffer[] = [];
  private fragmentedOpcode: number | null = null;
  private readonly pendingOutbound: object[] = [];
  private expectedAccept = "";

  onmessage?: (message: object) => void;
  onclose?: (reason?: string) => void;

  constructor(options: { readonly socketPath: string; readonly requestPath: string }) {
    this.socketPath = options.socketPath;
    this.requestPath = options.requestPath;
  }

  /**
   * Connect to the Unix socket and complete the RFC 6455 HTTP/1.1 101 upgrade handshake.
   */
  async connect(timeoutMs = DEFAULT_CONNECT_TIMEOUT_MS): Promise<void> {
    if (this.upgraded) {
      return;
    }
    const wsKey = randomBytes(16).toString("base64");
    this.expectedAccept = createHash("sha1").update(`${wsKey}${WEBSOCKET_GUID}`).digest("base64");

    await new Promise<void>((resolveConnect, rejectConnect) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          this.close("CDP Unix socket handshake timed out");
          rejectConnect(new Error(`CDP Unix socket handshake timed out after ${timeoutMs}ms`));
        }
      }, timeoutMs);

      const finishOk = (): void => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolveConnect();
        }
      };

      const finishErr = (err: Error): void => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          this.close(err.message);
          rejectConnect(err);
        }
      };

      const socket = createConnection({ path: this.socketPath });
      this.socket = socket;

      socket.on("connect", () => {
        const upgradeRequest = [
          `GET ${this.requestPath} HTTP/1.1`,
          "Host: localhost",
          "Upgrade: websocket",
          "Connection: Upgrade",
          `Sec-WebSocket-Key: ${wsKey}`,
          "Sec-WebSocket-Version: 13",
          "",
          "",
        ].join("\r\n");
        socket.write(upgradeRequest);
      });

      socket.on("data", (chunk: Buffer) => {
        this.receiveBuffer =
          this.receiveBuffer.length === 0 ? chunk : Buffer.concat([this.receiveBuffer, chunk]);
        if (!this.upgraded) {
          const headerEnd = this.receiveBuffer.indexOf("\r\n\r\n");
          if (headerEnd === -1) {
            if (this.receiveBuffer.length > 16_384) {
              finishErr(new Error("CDP HTTP upgrade header exceeded 16 KiB limit"));
            }
            return;
          }
          const headerText = this.receiveBuffer.subarray(0, headerEnd).toString("utf8");
          this.receiveBuffer = this.receiveBuffer.subarray(headerEnd + 4);
          try {
            parseHttpUpgradeResponse(headerText, this.expectedAccept);
          } catch (error) {
            finishErr(error instanceof Error ? error : new Error(String(error)));
            return;
          }
          this.upgraded = true;
          this.flushPendingOutbound();
          finishOk();
        }
        this.drainFrames();
      });

      socket.on("error", (err) => {
        const wrapped = err instanceof Error ? err : new Error(String(err));
        if (!this.upgraded) {
          finishErr(wrapped);
        } else {
          this.handleClosed(wrapped.message);
        }
      });

      socket.on("close", () => {
        if (!this.upgraded) {
          finishErr(new Error("CDP Unix socket closed before WebSocket handshake completed"));
        } else {
          this.handleClosed("CDP Unix socket closed");
        }
      });
    });
  }

  send(message: object): void {
    if (this.closed) {
      return;
    }
    if (!this.upgraded || this.socket === null) {
      this.pendingOutbound.push(message);
      return;
    }
    const payload = Buffer.from(JSON.stringify(message), "utf8");
    this.socket.write(encodeClientWebSocketFrame(0x1, payload));
  }

  close(reason?: string): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    const sock = this.socket;
    this.socket = null;
    if (sock !== null && !sock.destroyed) {
      if (this.upgraded) {
        try {
          sock.write(encodeClientWebSocketFrame(0x8, Buffer.alloc(0)));
        } catch {
          // Best-effort WebSocket close frame.
        }
      }
      sock.end();
      sock.destroy();
    }
    this.onclose?.(reason);
  }

  private flushPendingOutbound(): void {
    while (this.pendingOutbound.length > 0 && this.socket !== null && !this.closed) {
      const next = this.pendingOutbound.shift();
      if (next !== undefined) {
        const payload = Buffer.from(JSON.stringify(next), "utf8");
        this.socket.write(encodeClientWebSocketFrame(0x1, payload));
      }
    }
  }

  private handleClosed(reason: string): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.socket = null;
    this.onclose?.(reason);
  }

  private drainFrames(): void {
    while (!this.closed && this.receiveBuffer.length >= 2) {
      const firstByte = this.receiveBuffer[0];
      const secondByte = this.receiveBuffer[1];
      if (firstByte === undefined || secondByte === undefined) {
        return;
      }
      const fin = (firstByte & 0x80) !== 0;
      const opcode = firstByte & 0x0f;
      const masked = (secondByte & 0x80) !== 0;
      let payloadLength = secondByte & 0x7f;
      let offset = 2;

      if (payloadLength === 126) {
        if (this.receiveBuffer.length < 4) {
          return;
        }
        payloadLength = this.receiveBuffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLength === 127) {
        if (this.receiveBuffer.length < 10) {
          return;
        }
        const bigLen = this.receiveBuffer.readBigUInt64BE(2);
        if (bigLen > BigInt(MAX_WS_MESSAGE_BYTES)) {
          this.close("CDP WebSocket frame exceeds size limit");
          return;
        }
        payloadLength = Number(bigLen);
        offset = 10;
      }

      if (payloadLength > MAX_WS_MESSAGE_BYTES) {
        this.close("CDP WebSocket frame exceeds size limit");
        return;
      }

      const maskLength = masked ? 4 : 0;
      const totalFrameBytes = offset + maskLength + payloadLength;
      if (this.receiveBuffer.length < totalFrameBytes) {
        return;
      }

      let payload: Buffer;
      if (masked) {
        const maskKey = this.receiveBuffer.subarray(offset, offset + 4);
        const raw = this.receiveBuffer.subarray(offset + 4, totalFrameBytes);
        payload = Buffer.allocUnsafe(payloadLength);
        for (let i = 0; i < payloadLength; i += 1) {
          payload[i] = (raw[i] ?? 0) ^ (maskKey[i & 3] ?? 0);
        }
      } else {
        payload = Buffer.from(this.receiveBuffer.subarray(offset, totalFrameBytes));
      }

      this.receiveBuffer = this.receiveBuffer.subarray(totalFrameBytes);
      this.handleFrame(fin, opcode, payload);
    }
  }

  private handleFrame(fin: boolean, opcode: number, payload: Buffer): void {
    if (opcode === 0x9) {
      // Ping -> Pong
      if (this.socket !== null && !this.closed) {
        this.socket.write(encodeClientWebSocketFrame(0xa, payload));
      }
      return;
    }
    if (opcode === 0xa) {
      // Pong
      return;
    }
    if (opcode === 0x8) {
      // Close
      this.close("peer sent WebSocket close frame");
      return;
    }

    if (opcode === 0x1 || opcode === 0x2) {
      if (fin) {
        this.deliverPayload(opcode, payload);
      } else {
        this.fragmentedOpcode = opcode;
        this.fragmentedChunks = [payload];
      }
      return;
    }

    if (opcode === 0x0 && this.fragmentedOpcode !== null) {
      this.fragmentedChunks.push(payload);
      const total = this.fragmentedChunks.reduce((acc, part) => acc + part.length, 0);
      if (total > MAX_WS_MESSAGE_BYTES) {
        this.close("fragmented CDP WebSocket message exceeds size limit");
        return;
      }
      if (fin) {
        const combined = Buffer.concat(this.fragmentedChunks);
        const op = this.fragmentedOpcode;
        this.fragmentedOpcode = null;
        this.fragmentedChunks = [];
        this.deliverPayload(op, combined);
      }
    }
  }

  private deliverPayload(opcode: number, payload: Buffer): void {
    if (opcode !== 0x1) {
      return;
    }
    try {
      const parsed: unknown = JSON.parse(payload.toString("utf8"));
      if (typeof parsed === "object" && parsed !== null) {
        this.onmessage?.(parsed);
      }
    } catch {
      this.close("malformed JSON payload received on CDP WebSocket");
    }
  }
}

/**
 * Bounded per-session log ring buffer surviving page navigations and redacting secrets.
 */
export class PageLogCollector {
  private readonly capacity: number;
  private readonly entries: CapturedPageLog[] = [];
  private readonly attachedPages = new WeakSet<Page>();

  constructor(capacity = DEFAULT_LOG_CAPACITY) {
    this.capacity = Math.max(10, capacity);
  }

  attachPage(page: Page): void {
    if (this.attachedPages.has(page)) {
      return;
    }
    this.attachedPages.add(page);

    page.on("console", (msg: ConsoleMessage) => {
      const type = msg.type();
      const level = normalizeConsoleLevel(type);
      this.push({
        timestampMs: Date.now(),
        pageUrl: scrubSensitiveText(page.url()),
        source: "console",
        level,
        text: scrubSensitiveText(msg.text()),
      });
    });

    page.on("pageerror", (error: Error) => {
      this.push({
        timestampMs: Date.now(),
        pageUrl: scrubSensitiveText(page.url()),
        source: "pageerror",
        level: "error",
        text: scrubSensitiveText(error.stack ?? error.message),
      });
    });

    page.on("requestfailed", (req: Request) => {
      const failure = req.failure()?.errorText ?? "request failed";
      this.push({
        timestampMs: Date.now(),
        pageUrl: scrubSensitiveText(page.url()),
        source: "network",
        level: "error",
        text: scrubSensitiveText(`${req.method()} ${req.url()} -> ${failure}`),
      });
    });

    page.on("response", (res: Response) => {
      if (res.status() >= 400) {
        this.push({
          timestampMs: Date.now(),
          pageUrl: scrubSensitiveText(page.url()),
          source: "network",
          level: res.status() >= 500 ? "error" : "warn",
          text: scrubSensitiveText(
            `${res.request().method()} ${res.url()} -> HTTP ${res.status()}`,
          ),
        });
      }
    });
  }

  push(entry: CapturedPageLog): void {
    if (this.entries.length >= this.capacity) {
      this.entries.shift();
    }
    this.entries.push(entry);
  }

  all(): readonly CapturedPageLog[] {
    return this.entries;
  }

  clear(): void {
    this.entries.length = 0;
  }
}

function normalizeConsoleLevel(consoleType: string): CapturedPageLog["level"] {
  switch (consoleType) {
    case "error":
    case "assert":
      return "error";
    case "warning":
    case "warn":
      return "warn";
    case "info":
      return "info";
    case "debug":
    case "trace":
      return "debug";
    default:
      return "log";
  }
}

/**
 * Default in-process bridge used when no external daemon RPC bridge is wired.
 */
export function createLocalSessionBridge(): SessionBridge {
  return {
    async releasePage(request: ReleasePageRequest): Promise<ReleasePageResult> {
      const result: ReleasePageResult = {
        released: true,
        keepTabOpen: request.keepTabOpen,
      };
      if (request.reason !== undefined) {
        return { ...result, reason: request.reason };
      }
      return result;
    },
    async handoff(request: HandoffRequest): Promise<HandoffResult> {
      return {
        status: "requested",
        reason: request.reason,
        elapsedMs: 0,
      };
    },
  };
}

/**
 * Stateful isolated executor session holding Playwright handles, persistent user `state`,
 * cached CDP sessions, bounded log buffers, contained artifact/download paths, and bridge hooks.
 */
export class ExecutorSession {
  readonly browser: Browser;
  readonly context: BrowserContext;
  readonly artifactsDir: string;
  readonly downloadsDir: string;
  readonly state: Record<string, unknown> = {};
  readonly logs: PageLogCollector;
  readonly bridge: SessionBridge;
  readonly cdpSessions = new WeakMap<Page, CDPSession>();
  private currentPage: Page | null;
  private readonly closeHook: (() => Promise<void>) | undefined;
  private closed = false;

  constructor(options: {
    readonly browser: Browser;
    readonly context: BrowserContext;
    readonly page: Page | null;
    readonly artifactsDir: string;
    readonly bridge?: SessionBridge;
    readonly closeHook?: () => Promise<void>;
  }) {
    this.browser = options.browser;
    this.context = options.context;
    this.currentPage = options.page;
    mkdirSync(options.artifactsDir, { recursive: true });
    this.artifactsDir = options.artifactsDir;
    this.downloadsDir = resolveContainedArtifactPath(this.artifactsDir, "downloads");
    mkdirSync(this.downloadsDir, { recursive: true });
    this.logs = new PageLogCollector();
    this.bridge = options.bridge ?? createLocalSessionBridge();
    this.closeHook = options.closeHook;

    for (const existing of this.context.pages()) {
      this.logs.attachPage(existing);
    }
    this.context.on("page", (newPage) => {
      this.logs.attachPage(newPage);
      if (this.currentPage === null || this.currentPage.isClosed()) {
        this.currentPage = newPage;
      }
    });
  }

  async ensurePage(): Promise<Page> {
    if (this.currentPage !== null && !this.currentPage.isClosed()) {
      return this.currentPage;
    }
    const existing = this.context.pages().find((candidate) => !candidate.isClosed());
    if (existing !== undefined) {
      this.currentPage = existing;
      this.logs.attachPage(existing);
      return existing;
    }
    const created = await this.context.newPage();
    this.currentPage = created;
    this.logs.attachPage(created);
    return created;
  }

  get activePage(): Page | null {
    if (this.currentPage !== null && !this.currentPage.isClosed()) {
      return this.currentPage;
    }
    return this.context.pages().find((candidate) => !candidate.isClosed()) ?? null;
  }

  setActivePage(page: Page): void {
    this.currentPage = page;
    this.logs.attachPage(page);
  }

  resolveArtifactPath(userRelPath: string): string {
    return resolveContainedArtifactPath(this.artifactsDir, userRelPath);
  }

  isClosed(): boolean {
    return this.closed;
  }

  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    if (this.closeHook !== undefined) {
      await this.closeHook();
    } else {
      await this.browser.close();
    }
  }
}

/**
 * Connect Playwright over a session-scoped `cdp.sock` (`AF_UNIX`) using a 128-bit token
 * and zero HTTP `Origin` header.
 */
export async function connectSessionOverUnixSocket(
  options: UnixCdpConnectOptions,
): Promise<ExecutorSession> {
  const socketPath = validateUnixSocketPath(options.socketPath);
  const token = validateSessionToken(options.sessionToken);
  const requestPath = options.requestPath ?? `/session/${token}`;
  const timeoutMs = options.timeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;

  const transport = new UnixCdpWebSocketTransport({ socketPath, requestPath });
  await transport.connect(timeoutMs);

  const browser = await chromium.connectOverCDP(transport, { timeout: timeoutMs });
  const contexts = browser.contexts();
  const context = contexts[0] ?? (await browser.newContext());
  const firstPage = context.pages()[0] ?? null;

  const sessionOptions = {
    browser,
    context,
    page: firstPage,
    artifactsDir: options.artifactsDir,
    ...(options.bridge !== undefined ? { bridge: options.bridge } : {}),
    closeHook: async () => {
      try {
        await browser.close();
      } finally {
        transport.close("session closed");
      }
    },
  };
  return new ExecutorSession(sessionOptions);
}

/**
 * Connect Playwright over a loopback CDP URL (`ws://127.0.0.1:...` or `http://127.0.0.1:...`).
 */
export async function connectSessionOverCdpUrl(
  options: UrlCdpConnectOptions,
): Promise<ExecutorSession> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
  const browser = await chromium.connectOverCDP(options.endpointUrl, { timeout: timeoutMs });
  const contexts = browser.contexts();
  const context = contexts[0] ?? (await browser.newContext());
  const firstPage = context.pages()[0] ?? null;

  return new ExecutorSession({
    browser,
    context,
    page: firstPage,
    artifactsDir: options.artifactsDir,
    ...(options.bridge !== undefined ? { bridge: options.bridge } : {}),
  });
}

/**
 * Launch an isolated stock Playwright Chromium instance with `chromiumSandbox: true`
 * strictly enforced and an isolated temporary artifact directory (never touching any live user profile).
 */
export async function launchIsolatedSandboxedBrowser(
  options: IsolatedLaunchOptions = {},
): Promise<IsolatedBrowserHandle> {
  assertSandboxedChromiumLaunch({
    chromiumSandbox: true,
    ...(options.args !== undefined ? { args: options.args } : {}),
  });

  const tempRootDir = mkdtempSync(join(tmpdir(), "oxi-bu-isolated-"));
  const artifactsDir = options.artifactsDir ?? join(tempRootDir, "artifacts");
  mkdirSync(artifactsDir, { recursive: true });
  const headless = options.headless ?? true;

  type LaunchCandidate = {
    readonly label: string;
    readonly channel?: SupportedSandboxChannel;
    readonly executablePath?: string;
  };

  const candidates: LaunchCandidate[] = [];
  if (options.executablePath !== undefined) {
    candidates.push({ label: options.executablePath, executablePath: options.executablePath });
  } else if (options.channel !== undefined) {
    candidates.push({ label: options.channel, channel: options.channel });
  } else if (options.autoDetectChannel === true) {
    candidates.push(
      { label: "bundled-chromium" },
      { label: "chrome-beta", channel: "chrome-beta" },
      { label: "chrome", channel: "chrome" },
      { label: "chromium", channel: "chromium" },
    );
  } else {
    candidates.push({ label: "bundled-chromium" });
  }

  let browser: Browser | null = null;
  let channelUsed = "unknown";
  const errors: string[] = [];

  for (const candidate of candidates) {
    try {
      browser = await chromium.launch({
        headless,
        chromiumSandbox: true,
        timeout: options.launchTimeoutMs ?? 12_000,
        ...(candidate.channel !== undefined ? { channel: candidate.channel } : {}),
        ...(candidate.executablePath !== undefined
          ? { executablePath: candidate.executablePath }
          : {}),
        ...(options.args !== undefined ? { args: [...options.args] } : {}),
      });
      channelUsed = candidate.label;
      break;
    } catch (error) {
      const msg =
        error instanceof Error ? (error.message.split("\n")[0] ?? error.message) : String(error);
      errors.push(`${candidate.label}: ${msg}`);
    }
  }

  if (browser === null) {
    rmSync(tempRootDir, { recursive: true, force: true });
    throw new Error(
      `Unable to launch sandboxed Chromium (chromiumSandbox: true enforced): ${errors.join("; ")}`,
    );
  }

  const context = await browser.newContext({
    acceptDownloads: true,
    ...(options.viewport !== undefined ? { viewport: options.viewport } : {}),
    ...(options.deviceScaleFactor !== undefined
      ? { deviceScaleFactor: options.deviceScaleFactor }
      : {}),
  });
  const page = await context.newPage();

  let cleanedUp = false;
  const close = async (): Promise<void> => {
    if (cleanedUp) {
      return;
    }
    cleanedUp = true;
    try {
      await context.close();
    } catch {
      // Ignore already-closed context during teardown.
    }
    try {
      await browser.close();
    } catch {
      // Ignore already-closed browser during teardown.
    }
    rmSync(tempRootDir, { recursive: true, force: true });
  };

  const session = new ExecutorSession({
    browser,
    context,
    page,
    artifactsDir,
    ...(options.bridge !== undefined ? { bridge: options.bridge } : {}),
    closeHook: close,
  });

  return {
    browser,
    context,
    page,
    channelUsed,
    tempRootDir,
    session,
    close,
  };
}

/**
 * Probe whether a sandbox-capable Chromium channel is available on the current host.
 */
export async function probeSandboxedBrowserAvailability(): Promise<
  | { readonly available: true; readonly channel: string }
  | { readonly available: false; readonly reason: string }
> {
  try {
    const handle = await launchIsolatedSandboxedBrowser({
      headless: true,
      autoDetectChannel: true,
    });
    const channel = handle.channelUsed;
    await handle.close();
    return { available: true, channel };
  } catch (error) {
    return {
      available: false,
      reason: error instanceof Error ? error.message : String(error),
    };
  }
}

export { chromium };
