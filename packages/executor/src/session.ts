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
import { type BrowserChannel, MAX_CDP_WS_MESSAGE_BYTES } from "./contract.generated.ts";
import {
  assertSandboxedChromiumLaunch,
  resolveContainedArtifactPath,
  scrubSensitiveText,
  validateSessionToken,
  validateUnixSocketPath,
} from "./security.ts";

const WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
export const MAX_WS_MESSAGE_BYTES = MAX_CDP_WS_MESSAGE_BYTES;
const MAX_WS_CLOSE_REASON_BYTES = 123;
const WS_CLOSE_FLUSH_TIMEOUT_MS = 250;
const DEFAULT_LOG_CAPACITY = 500;
const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;
const MAX_CAPTURED_ERROR_BODY_CHARS = 2_048;
const MAX_ABSENT_CONTENT_TYPE_BYTES = 16_384;
const MAX_ERROR_BODY_BYTES = 65_536;
const MAX_IN_FLIGHT_ERROR_BODIES = 4;
const ERROR_BODY_TIMEOUT_MS = 250;

/** RFC 6455 normal closure status code (`1000`): daemon preserves the session for reuse. */
export const WS_CLOSE_NORMAL = 1000;

/**
 * RFC 6455 application-defined abnormal session closure status code (`4000`):
 * maps to `RelayEnd::Cancelled` in the daemon, triggering immediate verified tab cleanup.
 */
export const WS_CLOSE_ABNORMAL_SESSION = 4000;

export interface ExecutorSessionCloseOptions {
  /**
   * When `true`, emit `WS_CLOSE_ABNORMAL_SESSION` (`4000`) on the underlying CDP WebSocket
   * transport so the daemon observes `RelayEnd::Cancelled` and immediately closes agent tabs.
   */
  readonly abnormal?: boolean;
  /** Optional explicit RFC 6455 close status code (overrides `abnormal` when provided). */
  readonly closeCode?: number;
  /** Optional UTF-8 close reason (safely truncated to <= 123 bytes per RFC 6455 section 5.5). */
  readonly reason?: string;
}

/** Playwright `chromium.launch({ channel })` identifier. */
export type PlaywrightLaunchChannel =
  "chrome-beta" | "chrome" | "chrome-dev" | "chrome-canary" | "chromium" | "msedge";

/**
 * Contract [`BrowserChannel`] entries supported by Playwright's channel launcher, plus
 * Playwright's legacy `"msedge"` spelling for backwards compatibility.
 */
export type SupportedSandboxChannel =
  | Extract<
      BrowserChannel,
      "chrome-beta" | "chrome" | "chrome-dev" | "chrome-canary" | "chromium" | "edge"
    >
  | "msedge";

/** Map a contract channel (or legacy Playwright `"msedge"`) to Playwright's `channel` value. */
export function toPlaywrightLaunchChannel(
  channel: SupportedSandboxChannel,
): PlaywrightLaunchChannel {
  return channel === "edge" ? "msedge" : channel;
}

export type { BrowserChannel };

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
  readonly method?: string;
  readonly requestUrl?: string;
  readonly status?: number;
  readonly responseBody?: string;
}

interface MutableCapturedPageLog {
  timestampMs: number;
  pageUrl: string;
  source: "console" | "pageerror" | "network";
  level: "debug" | "log" | "info" | "warn" | "error";
  text: string;
  method?: string;
  requestUrl?: string;
  status?: number;
  responseBody?: string;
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

function isValidWireCloseCode(code: number): boolean {
  return (
    Number.isInteger(code) &&
    code >= 1000 &&
    code <= 4999 &&
    code !== 1004 &&
    code !== 1005 &&
    code !== 1006 &&
    code !== 1015
  );
}

function truncateUtf8Bytes(input: string, maxBytes: number): Buffer {
  if (maxBytes <= 0 || input.length === 0) {
    return Buffer.alloc(0);
  }
  const full = Buffer.from(input, "utf8");
  if (full.length <= maxBytes) {
    return full;
  }
  // Walk back past UTF-8 continuation bytes (0b10xxxxxx) so multi-byte characters are never split.
  let end = maxBytes;
  while (end > 0 && ((full[end] ?? 0) & 0xc0) === 0x80) {
    end -= 1;
  }
  return full.subarray(0, end);
}

function encodeCloseFramePayload(closeCode: number, reason?: string): Buffer {
  const effectiveCode = isValidWireCloseCode(closeCode) ? closeCode : WS_CLOSE_ABNORMAL_SESSION;
  const reasonBytes =
    reason !== undefined && reason.length > 0
      ? truncateUtf8Bytes(scrubSensitiveText(reason), MAX_WS_CLOSE_REASON_BYTES)
      : Buffer.alloc(0);
  const payload = Buffer.allocUnsafe(2 + reasonBytes.length);
  payload.writeUInt16BE(effectiveCode, 0);
  if (reasonBytes.length > 0) {
    reasonBytes.copy(payload, 2);
  }
  return payload;
}

function resolveSessionCloseCode(options?: ExecutorSessionCloseOptions): number {
  if (options?.closeCode !== undefined) {
    return options.closeCode;
  }
  return options?.abnormal === true ? WS_CLOSE_ABNORMAL_SESSION : WS_CLOSE_NORMAL;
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
  private pendingCloseCode: number | undefined;
  private pendingCloseReason: string | undefined;
  private closeFlushPromise: Promise<void> = Promise.resolve();

  onmessage?: (message: object) => void;
  onclose?: (reason?: string) => void;

  constructor(options: { readonly socketPath: string; readonly requestPath: string }) {
    this.socketPath = options.socketPath;
    this.requestPath = options.requestPath;
  }

  /**
   * Configure the default status code and reason used when `close()` is called without arguments
   * (for example by Playwright's `browser.close()`).
   */
  setPendingClose(closeCode: number, reason?: string): void {
    this.pendingCloseCode = closeCode;
    this.pendingCloseReason = reason;
  }

  /**
   * Wait for any outbound WebSocket close frame written during `close()` to flush to the socket.
   */
  async waitForCloseFlush(): Promise<void> {
    await this.closeFlushPromise;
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
          this.close("CDP Unix socket handshake timed out", WS_CLOSE_ABNORMAL_SESSION);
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
          this.close(err.message, WS_CLOSE_ABNORMAL_SESSION);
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

  close(reason?: string, closeCode?: number): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    const sock = this.socket;
    this.socket = null;
    const effectiveCode = closeCode ?? this.pendingCloseCode ?? WS_CLOSE_NORMAL;
    const effectiveReason = reason ?? this.pendingCloseReason;
    if (sock !== null && !sock.destroyed) {
      if (this.upgraded) {
        this.closeFlushPromise = new Promise<void>((resolve) => {
          let settled = false;
          const finish = (): void => {
            if (settled) {
              return;
            }
            settled = true;
            clearTimeout(timer);
            if (!sock.destroyed) {
              sock.destroy();
            }
            resolve();
          };
          const timer = setTimeout(finish, WS_CLOSE_FLUSH_TIMEOUT_MS);
          timer.unref();
          sock.once("error", finish);
          sock.once("close", finish);
          try {
            const payload = encodeCloseFramePayload(effectiveCode, effectiveReason);
            sock.write(encodeClientWebSocketFrame(0x8, payload));
            sock.end(finish);
            sock.unref();
          } catch {
            finish();
          }
        });
      } else {
        sock.end();
        sock.destroy();
        this.closeFlushPromise = Promise.resolve();
      }
    } else {
      this.closeFlushPromise = Promise.resolve();
    }
    this.onclose?.(effectiveReason);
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
          this.close("CDP WebSocket frame exceeds size limit", WS_CLOSE_ABNORMAL_SESSION);
          return;
        }
        payloadLength = Number(bigLen);
        offset = 10;
      }

      if (payloadLength > MAX_WS_MESSAGE_BYTES) {
        this.close("CDP WebSocket frame exceeds size limit", WS_CLOSE_ABNORMAL_SESSION);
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
      // Close: echo a valid peer close status code, default to 1000 for empty close frames,
      // and report abnormal closure if the peer sent a malformed 1-byte or invalid status payload.
      let echoCode = WS_CLOSE_NORMAL;
      if (payload.length === 1) {
        echoCode = WS_CLOSE_ABNORMAL_SESSION;
      } else if (payload.length >= 2) {
        const peerCode = payload.readUInt16BE(0);
        echoCode = isValidWireCloseCode(peerCode) ? peerCode : WS_CLOSE_ABNORMAL_SESSION;
      }
      this.close("peer sent WebSocket close frame", echoCode);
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
        this.close(
          "fragmented CDP WebSocket message exceeds size limit",
          WS_CLOSE_ABNORMAL_SESSION,
        );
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
      this.close("malformed JSON payload received on CDP WebSocket", WS_CLOSE_ABNORMAL_SESSION);
    }
  }
}

function getHeaderCaseInsensitive(
  headers: Readonly<Record<string, string>>,
  targetName: string,
): string | undefined {
  const direct = headers[targetName];
  if (direct !== undefined) {
    return direct;
  }
  const lower = targetName.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) {
      return value;
    }
  }
  return undefined;
}

function isReadableErrorContentType(contentType: string | undefined): boolean {
  if (contentType === undefined) {
    return true;
  }
  const mediaType = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  if (mediaType.length === 0) {
    return true;
  }
  if (mediaType.startsWith("text/")) {
    return true;
  }
  return (
    mediaType === "application/json" ||
    mediaType === "application/xml" ||
    mediaType === "application/javascript" ||
    mediaType === "application/x-www-form-urlencoded" ||
    mediaType.endsWith("+json") ||
    mediaType.endsWith("+xml")
  );
}

function isSmallBody(bytes: number, limit: number): boolean {
  return Number.isSafeInteger(bytes) && bytes > 0 && bytes <= limit;
}

function formatScrubbedErrorBody(rawBody: string): string {
  const normalized = rawBody.trim();
  if (normalized.length === 0) {
    return "";
  }
  const scrubbed = scrubSensitiveText(normalized);
  const suffix = "...[truncated]";
  if (scrubbed.length > MAX_CAPTURED_ERROR_BODY_CHARS) {
    const keepLen = Math.max(0, MAX_CAPTURED_ERROR_BODY_CHARS - suffix.length);
    return `${scrubbed.slice(0, keepLen)}${suffix}`;
  }
  return scrubbed;
}

/**
 * Bounded per-session log ring buffer surviving page navigations and redacting secrets.
 */
export class PageLogCollector {
  private readonly capacity: number;
  private readonly entries: MutableCapturedPageLog[] = [];
  private readonly attachedPages = new WeakSet<Page>();
  // A timeout ends the wait for diagnostics. Playwright calls cannot be cancelled,
  // so each one holds its slot until it actually settles.
  private inFlightBodies = 0;
  private readonly pendingBodyReads = new Map<
    MutableCapturedPageLog,
    { done: Promise<void>; finish: () => void }
  >();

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
      const method = req.method();
      const requestUrl = scrubSensitiveText(req.url());
      this.push({
        timestampMs: Date.now(),
        pageUrl: scrubSensitiveText(page.url()),
        source: "network",
        level: "error",
        text: scrubSensitiveText(`${method} ${requestUrl} -> ${failure}`),
        method,
        requestUrl,
      });
    });

    page.on("response", (res: Response) => {
      const status = res.status();
      if (status < 400) {
        return;
      }
      const request = res.request();
      const method = request.method();
      const requestUrl = scrubSensitiveText(res.url());
      const baseText = scrubSensitiveText(`${method} ${requestUrl} -> HTTP ${status}`);
      const entry: MutableCapturedPageLog = {
        timestampMs: Date.now(),
        pageUrl: scrubSensitiveText(page.url()),
        source: "network",
        level: status >= 500 ? "error" : "warn",
        text: baseText,
        method,
        requestUrl,
        status,
      };
      this.pushMutable(entry);

      if (method !== "HEAD" && this.inFlightBodies < MAX_IN_FLIGHT_ERROR_BODIES) {
        void this.captureErrorBody(res, request, entry).catch(() => {
          // Missing metadata, aborted requests and closed pages retain the status log.
        });
      }
    });
  }

  private trackBodyRead(entry: MutableCapturedPageLog): () => void {
    const { promise, resolve } = Promise.withResolvers<void>();
    const finish = () => {
      clearTimeout(timer);
      this.pendingBodyReads.delete(entry);
      resolve();
    };
    const timer = setTimeout(finish, ERROR_BODY_TIMEOUT_MS);
    timer.unref?.();
    this.pendingBodyReads.set(entry, { done: promise, finish });
    return finish;
  }

  private async captureErrorBody(
    res: Response,
    request: Request,
    entry: MutableCapturedPageLog,
  ): Promise<void> {
    if (typeof res.headers !== "function" || typeof res.text !== "function") return;
    const headers = res.headers();
    const type = getHeaderCaseInsensitive(headers, "content-type")?.trim();
    if (!isReadableErrorContentType(type)) return;

    // Both Content-Length and Request.sizes() describe encoded bytes. Neither
    // bounds the decoded text of a compressed response.
    const encoding = getHeaderCaseInsensitive(headers, "content-encoding");
    if (encoding !== undefined && encoding.trim().toLowerCase() !== "identity") return;
    const transfer = getHeaderCaseInsensitive(headers, "transfer-encoding")?.trim().toLowerCase();
    const length = getHeaderCaseInsensitive(headers, "content-length")?.trim();
    if (transfer !== undefined && (length !== undefined || transfer !== "chunked")) return;
    const limit = type ? MAX_ERROR_BODY_BYTES : MAX_ABSENT_CONTENT_TYPE_BYTES;
    if (length === undefined) {
      if (typeof res.finished !== "function" || typeof request.sizes !== "function") return;
    } else if (!/^\d+$/.test(length) || !isSmallBody(Number(length), limit)) {
      return;
    }

    const finish = this.trackBodyRead(entry);
    this.inFlightBodies++;
    try {
      if (length === undefined) {
        if ((await res.finished()) !== null || !this.pendingBodyReads.has(entry)) return;
        const { responseBodySize } = await request.sizes();
        if (!isSmallBody(responseBodySize, limit) || !this.pendingBodyReads.has(entry)) return;
      }
      const raw = await res.text();
      if (!this.pendingBodyReads.has(entry) || raw.length > limit) return;
      if ((!type && raw.includes("\0")) || Buffer.byteLength(raw) > limit) return;
      const body = formatScrubbedErrorBody(raw);
      if (body.length > 0) {
        entry.responseBody = body;
        entry.text += ` | body: ${body}`;
      }
    } finally {
      this.inFlightBodies--;
      finish();
    }
  }

  private pushMutable(entry: MutableCapturedPageLog): void {
    if (this.entries.length >= this.capacity) {
      const removed = this.entries.shift();
      if (removed) this.pendingBodyReads.get(removed)?.finish();
    }
    this.entries.push(entry);
  }

  push(entry: CapturedPageLog): void {
    this.pushMutable({ ...entry });
  }

  /** A caller can stop waiting early without discarding diagnostics for other readers. */
  async flushPendingBodies(timeoutMs = ERROR_BODY_TIMEOUT_MS): Promise<void> {
    if (this.pendingBodyReads.size === 0) {
      return;
    }
    const snapshot = Promise.all(Array.from(this.pendingBodyReads.values(), (read) => read.done));
    if (timeoutMs <= 0 || timeoutMs >= ERROR_BODY_TIMEOUT_MS) {
      await snapshot;
      return;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        snapshot,
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, timeoutMs);
          timer.unref?.();
        }),
      ]);
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }

  all(): readonly CapturedPageLog[] {
    return this.entries;
  }

  clear(): void {
    for (const read of this.pendingBodyReads.values()) read.finish();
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

// Keep retirement local to the session, including across executor engine instances.
const scopedSessions = new WeakSet<ExecutorSession>();
const retiring = new WeakMap<ExecutorSession, Promise<unknown>>();

export function hasUnconfirmedCleanup(session: ExecutorSession | null): boolean {
  return session !== null && retiring.has(session);
}

export function retireAfterAbort(session: ExecutorSession, drain: Promise<unknown>): void {
  const prior = retiring.get(session);
  // An external browser without a scoped close hook is not ours to close.
  const closing =
    prior === undefined && scopedSessions.has(session)
      ? session.close({ abnormal: true, reason: "cleanup_unconfirmed" })
      : undefined;
  retiring.set(session, Promise.allSettled([prior, drain, closing]));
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
  private readonly closeHook:
    | ((options?: ExecutorSessionCloseOptions) => Promise<void>)
    | undefined;
  private closed = false;
  private closePromise: Promise<void> | null = null;

  constructor(options: {
    readonly browser: Browser;
    readonly context: BrowserContext;
    readonly page: Page | null;
    readonly artifactsDir: string;
    readonly bridge?: SessionBridge;
    readonly closeHook?: (options?: ExecutorSessionCloseOptions) => Promise<void>;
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
    if (this.closeHook !== undefined) scopedSessions.add(this);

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

  async close(options?: ExecutorSessionCloseOptions): Promise<void> {
    if (this.closePromise !== null) {
      await this.closePromise;
      return;
    }
    this.closed = true;
    this.closePromise = (async () => {
      if (this.closeHook !== undefined) {
        await this.closeHook(options);
      } else {
        await this.browser.close();
      }
    })();
    await this.closePromise;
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
    closeHook: async (closeOptions?: ExecutorSessionCloseOptions) => {
      const closeCode = resolveSessionCloseCode(closeOptions);
      const closeReason = closeOptions?.reason ?? "session closed";
      if (closeCode !== WS_CLOSE_NORMAL) {
        // Send the non-normal close code first so Playwright's browser.close() cannot emit
        // a normal 1000 close frame ahead of it and the daemon triggers immediate cleanup.
        transport.close(closeReason, closeCode);
        await transport.waitForCloseFlush();
        try {
          await browser.close();
        } catch {
          // Best-effort Playwright teardown after transport termination.
        }
        return;
      }
      transport.setPendingClose(closeCode, closeReason);
      try {
        await browser.close();
      } finally {
        transport.close(closeReason, closeCode);
        await transport.waitForCloseFlush();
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
    readonly channel?: PlaywrightLaunchChannel;
    readonly executablePath?: string;
  };

  const candidates: LaunchCandidate[] = [];
  if (options.executablePath !== undefined) {
    candidates.push({ label: options.executablePath, executablePath: options.executablePath });
  } else if (options.channel !== undefined) {
    candidates.push({
      label: options.channel,
      channel: toPlaywrightLaunchChannel(options.channel),
    });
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
