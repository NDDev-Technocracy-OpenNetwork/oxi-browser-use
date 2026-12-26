// SPDX-License-Identifier: Apache-2.0

import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import type { Browser, BrowserContext, CDPSession, Frame, Page, Response } from "playwright-core";
import { serializeValueForOutput } from "./execution.ts";
import {
  assertSandboxedChromiumLaunch,
  buildBadgeOverlayCss,
  buildMinimalExecutorEnv,
  captureCleanScreenshot,
  cleanHtmlString,
  computeBadgePlacements,
  connectSessionOverUnixSocket,
  createDaemonSessionBridge,
  createSmartDiff,
  EXECUTOR_PROTOCOL_VERSION,
  type ExecutionResponse,
  ExecutionSteps,
  ExecutorEngine,
  ExecutorSession,
  type ExecutorSessionCloseOptions,
  filterLinesWithContext,
  foldConsecutiveLines,
  formatAccessibilitySnapshot,
  formatBoundedOutput,
  getCleanHTML,
  getLatestLogs,
  getPageMarkdown,
  handoff,
  intersectRects,
  normalizeSnapshotRef,
  PageLogCollector,
  type RawAxNode,
  type RawDomNode,
  readPngDimensions,
  releasePage,
  renderSemanticTreeToCleanHtml,
  renderSemanticTreeToMarkdown,
  resolveContainedArtifactPath,
  runCliMain,
  runNdjsonLoop,
  type SemanticElementNode,
  type SessionBridge,
  type SnapshotResult,
  sanitizeArtifactFilename,
  screenshotWithAccessibilityLabels,
  scrubSensitiveText,
  UnixCdpWebSocketTransport,
  validateSessionToken,
  validateUnixSocketPath,
  WS_CLOSE_ABNORMAL_SESSION,
  WS_CLOSE_NORMAL,
} from "./index.ts";
import { translateCandidatesToDocument, writeFileNoFollow } from "./visual.ts";

describe("executor security boundary & realpath jail", () => {
  test("rejects lexical traversal, absolute paths, and NUL bytes", () => {
    const dir = mkdtempSync(join(tmpdir(), "oxi-bu-exec-"));
    try {
      const ok = resolveContainedArtifactPath(dir, "shots/page.png");
      expect(ok.endsWith("/shots/page.png")).toBe(true);
      expect(() => resolveContainedArtifactPath(dir, "../escape.txt")).toThrow();
      expect(() => resolveContainedArtifactPath(dir, "shots/../../escape.txt")).toThrow();
      expect(() => resolveContainedArtifactPath(dir, "/etc/passwd")).toThrow();
      expect(() => resolveContainedArtifactPath(dir, "shots/bad\0name.png")).toThrow();
      expect(() => resolveContainedArtifactPath(dir, "")).toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("rejects existing directory symlinks, file symlinks, and dangling symlink escapes", () => {
    const root = mkdtempSync(join(tmpdir(), "oxi-bu-jail-root-"));
    const outside = mkdtempSync(join(tmpdir(), "oxi-bu-jail-out-"));
    try {
      writeFileSync(join(outside, "secret.txt"), "top-secret");
      mkdirSync(join(root, "nested"), { recursive: true });

      // Directory symlink pointing outside root
      symlinkSync(outside, join(root, "escape-dir"));
      expect(() => resolveContainedArtifactPath(root, "escape-dir/secret.txt")).toThrow(
        /escapes session boundary/,
      );
      expect(() => resolveContainedArtifactPath(root, "escape-dir/new-file.png")).toThrow(
        /escapes session boundary/,
      );

      // Direct file symlink pointing outside root
      symlinkSync(join(outside, "secret.txt"), join(root, "escape-file.txt"));
      expect(() => resolveContainedArtifactPath(root, "escape-file.txt")).toThrow(
        /escapes session boundary/,
      );

      // Dangling symlink pointing to non-existent file outside root
      symlinkSync(join(outside, "nonexistent-target.png"), join(root, "dangling.png"));
      expect(() => resolveContainedArtifactPath(root, "dangling.png")).toThrow(
        /escapes session boundary/,
      );

      // Relative symlink pointing safely inside root stays allowed
      symlinkSync("./nested", join(root, "safe-alias"));
      const contained = resolveContainedArtifactPath(root, "safe-alias/ok.png");
      expect(contained.endsWith("/nested/ok.png")).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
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

  test("enforces chromiumSandbox: true and rejects forbidden flags", () => {
    expect(() => assertSandboxedChromiumLaunch({ chromiumSandbox: true })).not.toThrow();
    expect(() => assertSandboxedChromiumLaunch({ chromiumSandbox: false })).toThrow(
      /chromiumSandbox/,
    );
    expect(() =>
      assertSandboxedChromiumLaunch({ chromiumSandbox: true, args: ["--no-sandbox"] }),
    ).toThrow(/forbidden Chromium argument/);
    expect(() =>
      assertSandboxedChromiumLaunch({
        chromiumSandbox: true,
        args: ["--user-data-dir=/home/user/.config/google-chrome"],
      }),
    ).toThrow(/--user-data-dir/);

    const forbiddenArgs: readonly (readonly string[])[] = [
      ["--disable-namespace-sandbox"],
      ["--disable-seccomp-filter-sandbox"],
      ["--disable-gpu-sandbox"],
      ["--no-zygote"],
      ["--single-process"],
      ["--remote-debugging-port=9222"],
      ["--remote-debugging-port", "0"],
      ["--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-address", "0.0.0.0"],
      ["--DISABLE-GPU-SANDBOX"],
      ["--disable-features=SitePerProcess"],
      ["--disable-features=TranslateUI,IsolateOrigins,Foo"],
      ["--disable-features=siteperprocess:param/1"],
      ["--disable-features", "ISOLATEORIGINS"],
    ];
    for (const args of forbiddenArgs) {
      expect(() => assertSandboxedChromiumLaunch({ chromiumSandbox: true, args })).toThrow(
        /security invariant violated/,
      );
    }

    // Benign feature flags stay allowed.
    expect(() =>
      assertSandboxedChromiumLaunch({
        chromiumSandbox: true,
        args: ["--disable-features=TranslateUI,OptimizationHints"],
      }),
    ).not.toThrow();
  });

  test("gates loopback-only remote debugging behind explicit allowLoopbackRemoteDebugging opt-in", () => {
    const validLoopbackCombos: readonly (readonly string[])[] = [
      ["--headless=new", "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-port=0", "--remote-debugging-address=::1"],
      ["--remote-debugging-port", "0", "--remote-debugging-address", "127.0.0.1"],
      ["--remote-debugging-port", "0", "--remote-debugging-address", "::1"],
      ["--remote-debugging-port=0", "--remote-debugging-address", "127.0.0.1"],
      ["--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0"],
      ["--REMOTE-DEBUGGING-PORT=0", "--REMOTE-DEBUGGING-ADDRESS=127.0.0.1"],
    ];

    // Fail-closed by default (omitted or explicit false).
    for (const args of validLoopbackCombos) {
      expect(() => assertSandboxedChromiumLaunch({ chromiumSandbox: true, args })).toThrow(
        /forbidden Chromium argument/,
      );
      expect(() =>
        assertSandboxedChromiumLaunch({
          chromiumSandbox: true,
          args,
          allowLoopbackRemoteDebugging: false,
        }),
      ).toThrow(/forbidden Chromium argument/);
    }

    // Permitted when explicitly opted in with strict ephemeral port 0 + loopback address.
    for (const args of validLoopbackCombos) {
      expect(() =>
        assertSandboxedChromiumLaunch({
          chromiumSandbox: true,
          args,
          allowLoopbackRemoteDebugging: true,
        }),
      ).not.toThrow();
    }
    expect(() =>
      assertSandboxedChromiumLaunch({
        chromiumSandbox: true,
        args: ["--headless=new"],
        allowLoopbackRemoteDebugging: true,
      }),
    ).not.toThrow();

    // Still rejects non-zero/malformed ports, missing/non-loopback addresses, duplicates,
    // sandbox downgrades, and --user-data-dir even when opted in.
    const rejectedEvenWithOptIn: readonly (readonly string[])[] = [
      ["--remote-debugging-port=9222", "--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-port", "9222", "--remote-debugging-address", "127.0.0.1"],
      ["--remote-debugging-port=00", "--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-port=-0", "--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-port=", "--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-port", "--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-port"],
      ["--remote-debugging-port=0 ", "--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-port", " 0", "--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-port=0"],
      ["--remote-debugging-port", "0"],
      ["--remote-debugging-address=127.0.0.1"],
      ["--remote-debugging-address=::1"],
      ["--remote-debugging-port=0", "--remote-debugging-address"],
      ["--remote-debugging-port=0", "--remote-debugging-address="],
      ["--remote-debugging-port=0", "--remote-debugging-address=0.0.0.0"],
      ["--remote-debugging-port", "0", "--remote-debugging-address", "0.0.0.0"],
      ["--remote-debugging-port=0", "--remote-debugging-address=198.51.100.10"],
      ["--remote-debugging-port=0", "--remote-debugging-address=::"],
      ["--remote-debugging-port=0", "--remote-debugging-address=localhost"],
      ["--remote-debugging-port=0", "--remote-debugging-address=[::1]"],
      ["--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1 "],
      [
        "--remote-debugging-port=0",
        "--remote-debugging-port=9222",
        "--remote-debugging-address=127.0.0.1",
      ],
      [
        "--remote-debugging-port=0",
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
      ],
      [
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-address=0.0.0.0",
      ],
      [
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-address=::1",
      ],
      ["--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1", "--no-sandbox"],
      [
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        "--disable-gpu-sandbox",
      ],
      [
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        "--disable-features=SitePerProcess",
      ],
      [
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        "--user-data-dir=/tmp/profile",
      ],
      [
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        "--user-data-dir",
        "/tmp/profile",
      ],
    ];
    for (const args of rejectedEvenWithOptIn) {
      expect(() =>
        assertSandboxedChromiumLaunch({
          chromiumSandbox: true,
          args,
          allowLoopbackRemoteDebugging: true,
        }),
      ).toThrow(/security invariant violated/);
    }

    expect(() =>
      assertSandboxedChromiumLaunch({
        chromiumSandbox: false,
        args: ["--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1"],
        allowLoopbackRemoteDebugging: true,
      }),
    ).toThrow(/chromiumSandbox/);
  });

  test("writeFileNoFollow creates 0600 files and rejects leaf symlinks", () => {
    const root = mkdtempSync(join(tmpdir(), "oxi-bu-nofollow-"));
    const outside = mkdtempSync(join(tmpdir(), "oxi-bu-nofollow-out-"));
    try {
      const target = join(root, "shot.png");
      writeFileNoFollow(target, Buffer.from("png-bytes"));
      expect(readFileSync(target, "utf8")).toBe("png-bytes");
      if (process.platform !== "win32") {
        const mode = lstatSync(target).mode & 0o777;
        expect(mode).toBe(0o600);
      }

      const victim = join(outside, "victim.txt");
      writeFileSync(victim, "untouched");
      const leafLink = join(root, "leaf-link.png");
      symlinkSync(victim, leafLink);
      if (process.platform !== "win32") {
        expect(() => writeFileNoFollow(leafLink, Buffer.from("overwrite"))).toThrow();
        expect(readFileSync(victim, "utf8")).toBe("untouched");
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  test("validates session tokens, filenames, Unix socket paths, and scrubs secrets", () => {
    expect(validateSessionToken("0123456789abcdef0123456789abcdef")).toHaveLength(32);
    expect(() => validateSessionToken("short")).toThrow();
    expect(() => validateSessionToken("bad/token/with/slashes/0123456789")).toThrow();

    expect(sanitizeArtifactFilename("../../evil/report (1).csv")).toBe("report__1_.csv");
    expect(sanitizeArtifactFilename("...")).toBe("download.bin");

    const dir = mkdtempSync(join(tmpdir(), "oxi-bu-sockchk-"));
    try {
      const regularFile = join(dir, "not-a-sock");
      writeFileSync(regularFile, "x");
      expect(() => validateUnixSocketPath(regularFile)).toThrow(/not a Unix domain socket/);
      symlinkSync(regularFile, join(dir, "sym.sock"));
      expect(() => validateUnixSocketPath(join(dir, "sym.sock"))).toThrow(/symlinked/);
      expect(() => validateUnixSocketPath(`/${"a".repeat(120)}.sock`)).toThrow(/sun_path/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }

    const syntheticPat = ["ghp", "_", "1234567890abcdef1234567890"].join("");
    const scrubbed = scrubSensitiveText(
      `Authorization: Bearer abc123.def456 https://example.org/?token=secret99&ok=1 ${syntheticPat}`,
    );
    expect(scrubbed).not.toContain("abc123");
    expect(scrubbed).not.toContain("secret99");
    expect(scrubbed).not.toContain(syntheticPat);
    expect(scrubbed).toContain("ok=1");
  });
});

function encodeServerWsFrame(opcode: number, payload: Buffer, fin = true): Buffer {
  const len = payload.length;
  const headerLen = len < 126 ? 2 : 4;
  const out = Buffer.allocUnsafe(headerLen + len);
  out[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
  if (len < 126) {
    out[1] = len;
  } else {
    out[1] = 126;
    out.writeUInt16BE(len, 2);
  }
  payload.copy(out, headerLen);
  return out;
}

describe("UnixCdpWebSocketTransport over AF_UNIX", () => {
  test("connects over AF_UNIX with zero Origin header, exchanges JSON frames, and answers PING", async () => {
    const dir = mkdtempSync(join(tmpdir(), "oxi-ws-"));
    const sockPath = join(dir, "cdp.sock");
    let capturedRequestHeaders = "";
    const serverReceived: string[] = [];

    const server = createServer((socket: Socket) => {
      let upgraded = false;
      let buf = Buffer.alloc(0);
      socket.on("data", (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        if (!upgraded) {
          const end = buf.indexOf("\r\n\r\n");
          if (end === -1) {
            return;
          }
          capturedRequestHeaders = buf.subarray(0, end).toString("utf8");
          buf = buf.subarray(end + 4);
          const keyMatch = /Sec-WebSocket-Key:\s*([^\r\n]+)/i.exec(capturedRequestHeaders);
          const wsKey = keyMatch?.[1]?.trim() ?? "";
          const accept = createHash("sha1")
            .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
            .digest("base64");
          socket.write(
            [
              "HTTP/1.1 101 Switching Protocols",
              "Upgrade: websocket",
              "Connection: Upgrade",
              `Sec-WebSocket-Accept: ${accept}`,
              "",
              "",
            ].join("\r\n"),
          );
          upgraded = true;
          // Send a PING frame followed by a fragmented JSON response.
          socket.write(encodeServerWsFrame(0x9, Buffer.from("ping-1")));
        }

        // Decode masked client frames
        while (buf.length >= 6) {
          const opcode = (buf[0] ?? 0) & 0x0f;
          const payloadLen = (buf[1] ?? 0) & 0x7f;
          if (buf.length < 2 + 4 + payloadLen) {
            break;
          }
          const mask = buf.subarray(2, 6);
          const masked = buf.subarray(6, 6 + payloadLen);
          const unmasked = Buffer.allocUnsafe(payloadLen);
          for (let i = 0; i < payloadLen; i += 1) {
            unmasked[i] = (masked[i] ?? 0) ^ (mask[i & 3] ?? 0);
          }
          buf = buf.subarray(6 + payloadLen);

          if (opcode === 0x1) {
            const text = unmasked.toString("utf8");
            serverReceived.push(text);
            // Reply with a 2-fragment text frame.
            const reply = JSON.stringify({ id: 1, result: { product: "Chromium/Mock" } });
            const mid = Math.floor(reply.length / 2);
            socket.write(encodeServerWsFrame(0x1, Buffer.from(reply.slice(0, mid)), false));
            socket.write(encodeServerWsFrame(0x0, Buffer.from(reply.slice(mid)), true));
          } else if (opcode === 0xa) {
            serverReceived.push(`PONG:${unmasked.toString("utf8")}`);
          }
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(sockPath, resolve));

    try {
      const transport = new UnixCdpWebSocketTransport({
        socketPath: sockPath,
        requestPath: "/session/0123456789abcdef0123456789abcdef",
      });

      const receivedMessages: object[] = [];
      const gotReply = new Promise<void>((resolve) => {
        Object.assign(transport, {
          onmessage: (msg: object) => {
            receivedMessages.push(msg);
            resolve();
          },
        });
      });

      await transport.connect(5_000);
      expect(capturedRequestHeaders).toContain(
        "GET /session/0123456789abcdef0123456789abcdef HTTP/1.1",
      );
      expect(capturedRequestHeaders.toLowerCase()).not.toContain("origin:");

      transport.send({ id: 1, method: "Browser.getVersion" });
      await gotReply;

      expect(receivedMessages).toEqual([{ id: 1, result: { product: "Chromium/Mock" } }]);
      expect(serverReceived).toContain("PONG:ping-1");
      transport.close();
    } finally {
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

interface CapturedCloseFrame {
  readonly fin: boolean;
  readonly masked: boolean;
  readonly payload: Buffer;
  readonly code: number | null;
  readonly reasonBytes: Buffer;
  readonly reason: string;
}

interface MockUnixWsServer {
  readonly dir: string;
  readonly socketPath: string;
  readonly closeFrames: CapturedCloseFrame[];
  waitForCloseFrame(timeoutMs?: number): Promise<CapturedCloseFrame>;
  sendRawFrame(frame: Buffer): void;
  close(): Promise<void>;
}

const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true });

async function startMockUnixWsServer(options?: {
  readonly onUpgrade?: (socket: Socket) => void;
  readonly onTextMessage?: (text: string, socket: Socket) => void;
}): Promise<MockUnixWsServer> {
  const dir = mkdtempSync(join(tmpdir(), "oxi-ws-close-"));
  const socketPath = join(dir, "cdp.sock");
  const closeFrames: CapturedCloseFrame[] = [];
  const activeSockets = new Set<Socket>();
  let latestSocket: Socket | null = null;
  let closeWaiter: ((frame: CapturedCloseFrame) => void) | null = null;

  const server = createServer((socket: Socket) => {
    activeSockets.add(socket);
    latestSocket = socket;
    socket.on("close", () => {
      activeSockets.delete(socket);
    });
    let upgraded = false;
    let buf: Buffer = Buffer.alloc(0);

    socket.on("data", (chunk: Buffer) => {
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const end = buf.indexOf("\r\n\r\n");
        if (end === -1) {
          return;
        }
        const headers = buf.subarray(0, end).toString("utf8");
        buf = buf.subarray(end + 4);
        const keyMatch = /Sec-WebSocket-Key:\s*([^\r\n]+)/i.exec(headers);
        const wsKey = keyMatch?.[1]?.trim() ?? "";
        const accept = createHash("sha1")
          .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
          .digest("base64");
        socket.write(
          [
            "HTTP/1.1 101 Switching Protocols",
            "Upgrade: websocket",
            "Connection: Upgrade",
            `Sec-WebSocket-Accept: ${accept}`,
            "",
            "",
          ].join("\r\n"),
        );
        upgraded = true;
        options?.onUpgrade?.(socket);
      }

      while (buf.length >= 2) {
        const firstByte = buf[0] ?? 0;
        const secondByte = buf[1] ?? 0;
        const fin = (firstByte & 0x80) !== 0;
        const opcode = firstByte & 0x0f;
        const masked = (secondByte & 0x80) !== 0;
        let payloadLen = secondByte & 0x7f;
        let offset = 2;
        if (payloadLen === 126) {
          if (buf.length < 4) {
            break;
          }
          payloadLen = buf.readUInt16BE(2);
          offset = 4;
        } else if (payloadLen === 127) {
          if (buf.length < 10) {
            break;
          }
          payloadLen = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < offset + maskLen + payloadLen) {
          break;
        }
        let payload: Buffer;
        if (masked) {
          const mask = buf.subarray(offset, offset + 4);
          const raw = buf.subarray(offset + 4, offset + 4 + payloadLen);
          payload = Buffer.allocUnsafe(payloadLen);
          for (let i = 0; i < payloadLen; i += 1) {
            payload[i] = (raw[i] ?? 0) ^ (mask[i & 3] ?? 0);
          }
        } else {
          payload = Buffer.from(buf.subarray(offset, offset + payloadLen));
        }
        buf = buf.subarray(offset + maskLen + payloadLen);

        if (opcode === 0x8) {
          const code = payload.length >= 2 ? payload.readUInt16BE(0) : null;
          const reasonBytes =
            payload.length >= 2 ? Buffer.from(payload.subarray(2)) : Buffer.alloc(0);
          const reason = strictUtf8Decoder.decode(reasonBytes);
          const captured: CapturedCloseFrame = {
            fin,
            masked,
            payload,
            code,
            reasonBytes,
            reason,
          };
          closeFrames.push(captured);
          const waiter = closeWaiter;
          closeWaiter = null;
          waiter?.(captured);
        } else if (opcode === 0x1) {
          options?.onTextMessage?.(payload.toString("utf8"), socket);
        }
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(socketPath, resolve));

  return {
    dir,
    socketPath,
    closeFrames,
    waitForCloseFrame(timeoutMs = 5_000): Promise<CapturedCloseFrame> {
      const existing = closeFrames[0];
      if (existing !== undefined) {
        return Promise.resolve(existing);
      }
      return new Promise<CapturedCloseFrame>((resolve, reject) => {
        const timer = setTimeout(() => {
          closeWaiter = null;
          reject(new Error(`timed out waiting for WebSocket close frame after ${timeoutMs}ms`));
        }, timeoutMs);
        closeWaiter = (frame: CapturedCloseFrame) => {
          clearTimeout(timer);
          resolve(frame);
        };
      });
    },
    sendRawFrame(frame: Buffer): void {
      if (latestSocket === null) {
        throw new Error("no active client socket connected");
      }
      latestSocket.write(frame);
    },
    async close(): Promise<void> {
      for (const sock of activeSockets) {
        sock.destroy();
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

function handleMinimalCdpHandshakeMessage(text: string, socket: Socket): void {
  const msg = JSON.parse(text) as { readonly id?: number; readonly method?: string };
  if (typeof msg.id !== "number") {
    return;
  }
  let result: Record<string, unknown> = {};
  if (msg.method === "Browser.getVersion") {
    result = {
      protocolVersion: "1.3",
      product: "Chrome/130.0.0.0",
      revision: "@mock",
      userAgent: "MockBrowser/1.0",
      jsVersion: "13.0",
    };
  } else if (msg.method === "Target.getBrowserContexts") {
    result = { browserContextIds: [] };
  }
  const reply = JSON.stringify({ id: msg.id, result });
  socket.write(encodeServerWsFrame(0x1, Buffer.from(reply, "utf8")));
}

function createTransportBackedSession(
  transport: UnixCdpWebSocketTransport,
  artifactsDir: string,
  bridge?: SessionBridge,
): ExecutorSession {
  const mockPage = {
    isClosed: () => false,
    on: () => {},
    once: () => {},
    url: () => "about:blank",
  } as unknown as Page;
  const mockContext = {
    pages: () => [mockPage],
    newPage: async () => mockPage,
    on: () => {},
  } as unknown as BrowserContext;
  const mockBrowser = {
    close: async () => {
      // Simulate Playwright's browser.close() calling transport.close() with no arguments.
      transport.close();
    },
  } as unknown as Browser;

  return new ExecutorSession({
    browser: mockBrowser,
    context: mockContext,
    page: mockPage,
    artifactsDir,
    ...(bridge !== undefined ? { bridge } : {}),
    closeHook: async (closeOptions?: ExecutorSessionCloseOptions) => {
      const closeCode =
        closeOptions?.closeCode ??
        (closeOptions?.abnormal === true ? WS_CLOSE_ABNORMAL_SESSION : WS_CLOSE_NORMAL);
      const closeReason = closeOptions?.reason ?? "session closed";
      if (closeCode !== WS_CLOSE_NORMAL) {
        transport.close(closeReason, closeCode);
        await transport.waitForCloseFlush();
        await mockBrowser.close().catch(() => {});
        return;
      }
      transport.setPendingClose(closeCode, closeReason);
      try {
        await mockBrowser.close();
      } finally {
        transport.close(closeReason, closeCode);
        await transport.waitForCloseFlush();
      }
    },
  });
}

describe("RFC 6455 close status codes, ExecutorSession.close & CLI lifecycle cleanup", () => {
  const testSessionPathId = "a".repeat(32);

  for (const scenario of ["timeout", "abort", "manual dispose", "reject", "late creation"]) {
    test(`unconfirmed helper cleanup: ${scenario} retires the owned session once`, async () => {
      const server = await startMockUnixWsServer();
      const transport = new UnixCdpWebSocketTransport({
        socketPath: server.socketPath,
        requestPath: `/session/${testSessionPathId}`,
      });
      let release!: () => void;
      const held = new Promise<void>((resolve) => {
        release = resolve;
      });
      let started!: () => void;
      const ready = new Promise<void>((resolve) => {
        started = resolve;
      });
      let disables = 0;
      const listeners = new EventEmitter();
      const cdp = Object.assign(listeners, {
        async send(method: string) {
          if (method === "Debugger.enable") {
            started();
            if (scenario === "late creation") await held;
          }
          if (method === "Debugger.disable") {
            disables++;
            if (scenario === "reject") throw new Error("private-fixture-detail");
            await held;
          }
          return {};
        },
      }) as unknown as CDPSession;
      try {
        await transport.connect(5_000);
        const session = createTransportBackedSession(transport, server.dir);
        session.cdpSessions.set(await session.ensurePage(), cdp);
        const engine = new ExecutorEngine({ session, maxOutputChars: 8 });
        const result = engine.execute({
          id: "held",
          timeout_ms: scenario === "abort" ? 5_000 : 80,
          code:
            scenario === "manual dispose"
              ? "const dbg = await createDebugger(); await dbg.dispose();"
              : "await createDebugger(); await new Promise(() => {});",
        });
        await ready;
        if (scenario === "abort") {
          await Bun.sleep(0);
          expect(engine.abort("held")).toBe(true);
        }
        const response = await Promise.race([result, Bun.sleep(1_500).then(() => undefined)]);
        expect(response).toBeDefined();
        expect(response?.ok).toBe(false);
        expect(response?.aborted).toBe(true);
        expect(response?.timed_out).toBe(scenario !== "abort");
        expect(response?.error?.message).toContain("cleanup_unconfirmed");
        expect(listeners.eventNames()).toEqual([]);
        expect(JSON.stringify(response)).not.toContain("private-fixture-detail");
        expect(engine.abort("held")).toBe(false);
        const frame = await server.waitForCloseFrame(1_000);
        expect(frame.code).toBe(WS_CLOSE_ABNORMAL_SESSION);
        expect(frame.reason).toBe("cleanup_unconfirmed");
        const next = await engine.execute({ id: "next", code: "state.reused = true" });
        expect(next.ok).toBe(false);
        expect(engine.state.reused).toBeUndefined();
        release();
        await Bun.sleep(0);
        await session.close();
        const retry = await new ExecutorEngine({ session }).execute({
          id: "retry",
          code: "state.reused = true",
        });
        expect(retry.error?.message).toContain("cleanup_unconfirmed");
        expect(session.state.reused).toBeUndefined();
        expect(listeners.eventNames()).toEqual([]);
        expect(disables).toBe(1);
        expect(server.closeFrames).toHaveLength(1);
      } finally {
        release();
        transport.close();
        await server.close();
      }
    });
  }

  for (const scoped of [true, false]) {
    test(`NDJSON reports uncertain cleanup before EOF with scoped close hook=${scoped}`, async () => {
      const dir = mkdtempSync(join(tmpdir(), "oxi-abort-eof-"));
      const input = new PassThrough();
      const output = new PassThrough();
      let received = "";
      output.setEncoding("utf8");
      output.on("data", (chunk: string) => {
        received += chunk;
      });
      let release!: () => void;
      const held = new Promise<void>((resolve) => {
        release = resolve;
      });
      let closes = 0;
      let browserCloses = 0;
      const page = { on() {}, once() {}, isClosed: () => false } as unknown as Page;
      const session = new ExecutorSession({
        artifactsDir: dir,
        page,
        context: { pages: () => [page], on() {} } as unknown as BrowserContext,
        browser: {
          async close() {
            browserCloses++;
          },
        } as unknown as Browser,
        ...(scoped
          ? {
              closeHook: async () => {
                closes++;
                await held;
              },
            }
          : {}),
      });
      const events = new EventEmitter();
      session.cdpSessions.set(
        page,
        Object.assign(events, {
          async send(method: string) {
            if (method === "Debugger.disable") await held;
            return {};
          },
        }) as unknown as CDPSession,
      );
      try {
        const blocked = {
          id: "one",
          code: "await createDebugger(); await new Promise(() => {});",
          timeout_ms: 80,
        };
        const next = { id: "two", code: "state.reused = true;" };
        const lines = [blocked, next, { shutdown: true }].map((msg) => JSON.stringify(msg));
        input.end(`${lines.join("\n")}\n`);
        const exit = runCliMain({
          argv: [
            "--cdp-socket",
            join(dir, "fixture.sock"),
            "--session-token",
            testSessionPathId,
            "--keep-session",
          ],
          env: {},
          stdin: input,
          stdout: output,
          signalTarget: new EventEmitter(),
          connectUnixSocket: async () => session,
        });
        await expect(exit).rejects.toThrow("cleanup_unconfirmed");
        const results = received
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line));
        expect(results).toHaveLength(3);
        expect(results[1]).toMatchObject({ id: "one", ok: false, timed_out: true, aborted: true });
        expect(results[1].error.message).toContain("cleanup_unconfirmed");
        expect(results[2]).toMatchObject({ id: "two", ok: false, timed_out: false });
        expect(session.state.reused).toBeUndefined();
        expect(closes).toBe(scoped ? 1 : 0);
        expect(browserCloses).toBe(0);
        expect(events.eventNames()).toEqual([]);
      } finally {
        release();
        if (scoped) await session.close();
        rmSync(dir, { recursive: true, force: true });
      }
    }, 2_500);
  }

  test("default transport.close('done') sends masked 0x8 frame with big-endian 1000 + 'done'", async () => {
    const server = await startMockUnixWsServer();
    try {
      const transport = new UnixCdpWebSocketTransport({
        socketPath: server.socketPath,
        requestPath: `/session/${testSessionPathId}`,
      });
      await transport.connect(5_000);
      transport.close("done");
      await transport.waitForCloseFlush();

      const frame = await server.waitForCloseFrame();
      expect(frame.fin).toBe(true);
      expect(frame.masked).toBe(true);
      expect(frame.code).toBe(WS_CLOSE_NORMAL);
      expect(frame.code).toBe(1000);
      expect(frame.reason).toBe("done");
      expect(frame.payload).toEqual(
        Buffer.concat([Buffer.from([0x03, 0xe8]), Buffer.from("done")]),
      );
    } finally {
      await server.close();
    }
  });

  test("transport.close() with no arguments still sends explicit 2-byte big-endian 1000 payload", async () => {
    const server = await startMockUnixWsServer();
    try {
      const transport = new UnixCdpWebSocketTransport({
        socketPath: server.socketPath,
        requestPath: `/session/${testSessionPathId}`,
      });
      await transport.connect(5_000);
      transport.close();
      await transport.waitForCloseFlush();

      const frame = await server.waitForCloseFrame();
      expect(frame.masked).toBe(true);
      expect(frame.code).toBe(1000);
      expect(frame.reason).toBe("");
      expect(frame.payload).toEqual(Buffer.from([0x03, 0xe8]));
    } finally {
      await server.close();
    }
  });

  test("transport.close('aborted', WS_CLOSE_ABNORMAL_SESSION) sends masked 0x8 frame with big-endian 4000 + 'aborted'", async () => {
    const server = await startMockUnixWsServer();
    try {
      const transport = new UnixCdpWebSocketTransport({
        socketPath: server.socketPath,
        requestPath: `/session/${testSessionPathId}`,
      });
      await transport.connect(5_000);
      transport.close("aborted", WS_CLOSE_ABNORMAL_SESSION);
      await transport.waitForCloseFlush();

      const frame = await server.waitForCloseFrame();
      expect(frame.fin).toBe(true);
      expect(frame.masked).toBe(true);
      expect(frame.code).toBe(WS_CLOSE_ABNORMAL_SESSION);
      expect(frame.code).toBe(4000);
      expect(frame.reason).toBe("aborted");
      expect(frame.payload).toEqual(
        Buffer.concat([Buffer.from([0x0f, 0xa0]), Buffer.from("aborted")]),
      );
    } finally {
      await server.close();
    }
  });

  test("truncates long ASCII and multi-byte UTF-8 close reasons safely to <= 125 total payload bytes", async () => {
    const cases: readonly {
      readonly label: string;
      readonly input: string;
      readonly expectedReason: string;
      readonly expectedTotalBytes: number;
    }[] = [
      {
        label: "ASCII > 123 bytes",
        input: "a".repeat(200),
        expectedReason: "a".repeat(123),
        expectedTotalBytes: 125,
      },
      {
        label: "2-byte UTF-8 straddling byte 123",
        input: `${"a".repeat(122)}é-tail`,
        expectedReason: "a".repeat(122),
        expectedTotalBytes: 124,
      },
      {
        label: "3-byte UTF-8 repeated",
        input: "中".repeat(50),
        expectedReason: "中".repeat(41),
        expectedTotalBytes: 125,
      },
      {
        label: "4-byte emoji straddling byte 123",
        input: `${"a".repeat(121)}🚀tail`,
        expectedReason: "a".repeat(121),
        expectedTotalBytes: 123,
      },
      {
        label: "4-byte emoji repeated",
        input: "🚀".repeat(40),
        expectedReason: "🚀".repeat(30),
        expectedTotalBytes: 122,
      },
    ];

    for (const tc of cases) {
      const server = await startMockUnixWsServer();
      try {
        const transport = new UnixCdpWebSocketTransport({
          socketPath: server.socketPath,
          requestPath: `/session/${testSessionPathId}`,
        });
        await transport.connect(5_000);
        transport.close(tc.input, WS_CLOSE_ABNORMAL_SESSION);
        await transport.waitForCloseFlush();

        const frame = await server.waitForCloseFrame();
        expect(frame.masked).toBe(true);
        expect(frame.code).toBe(WS_CLOSE_ABNORMAL_SESSION);
        expect(frame.payload.length).toBeLessThanOrEqual(125);
        expect(frame.payload.length).toBe(tc.expectedTotalBytes);
        expect(frame.reasonBytes.length).toBeLessThanOrEqual(123);
        expect(frame.reason).toBe(tc.expectedReason);
      } finally {
        await server.close();
      }
    }
  });

  test("malformed JSON from server causes transport to close with code 4000", async () => {
    const server = await startMockUnixWsServer({
      onUpgrade: (socket) => {
        socket.write(encodeServerWsFrame(0x1, Buffer.from("{malformed-json", "utf8")));
      },
    });
    try {
      const transport = new UnixCdpWebSocketTransport({
        socketPath: server.socketPath,
        requestPath: `/session/${testSessionPathId}`,
      });
      await transport.connect(5_000);

      const frame = await server.waitForCloseFrame();
      await transport.waitForCloseFlush();
      expect(frame.masked).toBe(true);
      expect(frame.code).toBe(WS_CLOSE_ABNORMAL_SESSION);
      expect(frame.reason).toContain("malformed JSON");
    } finally {
      await server.close();
    }
  });

  test("oversized frame header from server causes transport to close with code 4000", async () => {
    const oversizedHeader = Buffer.alloc(10);
    oversizedHeader[0] = 0x81; // FIN + text frame
    oversizedHeader[1] = 127; // 64-bit extended payload length
    oversizedHeader.writeBigUInt64BE(BigInt(64 * 1024 * 1024 + 1), 2);

    const server = await startMockUnixWsServer({
      onUpgrade: (socket) => {
        socket.write(oversizedHeader);
      },
    });
    try {
      const transport = new UnixCdpWebSocketTransport({
        socketPath: server.socketPath,
        requestPath: `/session/${testSessionPathId}`,
      });
      await transport.connect(5_000);

      const frame = await server.waitForCloseFrame();
      await transport.waitForCloseFlush();
      expect(frame.masked).toBe(true);
      expect(frame.code).toBe(WS_CLOSE_ABNORMAL_SESSION);
      expect(frame.reason).toContain("exceeds size limit");
    } finally {
      await server.close();
    }
  });

  test("connectSessionOverUnixSocket delivers close code 4000 on abnormal close and defaults to 1000 on plain close()", async () => {
    const abnormalServer = await startMockUnixWsServer({
      onTextMessage: handleMinimalCdpHandshakeMessage,
    });
    const normalServer = await startMockUnixWsServer({
      onTextMessage: handleMinimalCdpHandshakeMessage,
    });
    try {
      const abnormalSession = await connectSessionOverUnixSocket({
        socketPath: abnormalServer.socketPath,
        sessionToken: testSessionPathId,
        artifactsDir: join(abnormalServer.dir, "artifacts"),
        timeoutMs: 5_000,
      });
      await abnormalSession.close({ abnormal: true, reason: "signal" });

      const abnormalFrame = await abnormalServer.waitForCloseFrame();
      expect(abnormalFrame.masked).toBe(true);
      expect(abnormalFrame.code).toBe(WS_CLOSE_ABNORMAL_SESSION);
      expect(abnormalFrame.reason).toBe("signal");
      expect(abnormalServer.closeFrames).toHaveLength(1);

      const normalSession = await connectSessionOverUnixSocket({
        socketPath: normalServer.socketPath,
        sessionToken: testSessionPathId,
        artifactsDir: join(normalServer.dir, "artifacts"),
        timeoutMs: 5_000,
      });
      await normalSession.close();

      const normalFrame = await normalServer.waitForCloseFrame();
      expect(normalFrame.masked).toBe(true);
      expect(normalFrame.code).toBe(WS_CLOSE_NORMAL);
      expect(normalFrame.reason).toBe("session closed");
      expect(normalServer.closeFrames).toHaveLength(1);
    } finally {
      await abnormalServer.close();
      await normalServer.close();
    }
  });

  test("runCliMain defaults to close code 4000 on normal EOF, honors --keep-session and OXI_BROWSER_USE_KEEP_SESSION=1 with 1000, and cleans up signal listeners", async () => {
    const scenarios: readonly {
      readonly label: string;
      readonly argv: readonly string[];
      readonly env: Readonly<Record<string, string | undefined>>;
      readonly expectedCode: number;
      readonly expectedReason: string;
    }[] = [
      {
        label: "default EOF auto-cleanup",
        argv: [],
        env: {},
        expectedCode: WS_CLOSE_ABNORMAL_SESSION,
        expectedReason: "executor_exit",
      },
      {
        label: "explicit --keep-session flag",
        argv: ["--keep-session"],
        env: {},
        expectedCode: WS_CLOSE_NORMAL,
        expectedReason: "session_kept",
      },
      {
        label: "explicit OXI_BROWSER_USE_KEEP_SESSION=1 env",
        argv: [],
        env: { OXI_BROWSER_USE_KEEP_SESSION: "1" },
        expectedCode: WS_CLOSE_NORMAL,
        expectedReason: "session_kept",
      },
    ];

    for (const sc of scenarios) {
      const server = await startMockUnixWsServer();
      const signals = new EventEmitter();
      const input = new PassThrough();
      const output = new PassThrough();
      try {
        const artifactsDir = join(server.dir, "artifacts");
        input.end(`${JSON.stringify({ shutdown: true })}\n`);
        const exitCode = await runCliMain({
          argv: [
            "--cdp-socket",
            server.socketPath,
            "--session-token",
            testSessionPathId,
            "--artifacts-dir",
            artifactsDir,
            ...sc.argv,
          ],
          env: sc.env,
          stdin: input,
          stdout: output,
          signalTarget: signals,
          connectUnixSocket: async (opts) => {
            const transport = new UnixCdpWebSocketTransport({
              socketPath: opts.socketPath,
              requestPath: `/session/${opts.sessionToken}`,
            });
            await transport.connect(5_000);
            return createTransportBackedSession(transport, opts.artifactsDir);
          },
        });

        expect(exitCode).toBe(0);
        const frame = await server.waitForCloseFrame();
        expect(frame.code).toBe(sc.expectedCode);
        expect(frame.reason).toBe(sc.expectedReason);
        expect(signals.listenerCount("SIGINT")).toBe(0);
        expect(signals.listenerCount("SIGTERM")).toBe(0);
      } finally {
        await server.close();
      }
    }
  });

  test("runCliMain closes session with code 4000 on runNdjsonLoop exception even with --keep-session", async () => {
    const server = await startMockUnixWsServer();
    const signals = new EventEmitter();
    const input = new PassThrough();
    const output = new PassThrough();
    try {
      const artifactsDir = join(server.dir, "artifacts");
      await expect(
        runCliMain({
          argv: [
            "--cdp-socket",
            server.socketPath,
            "--session-token",
            testSessionPathId,
            "--artifacts-dir",
            artifactsDir,
            "--keep-session",
          ],
          env: {},
          stdin: input,
          stdout: output,
          signalTarget: signals,
          connectUnixSocket: async (opts) => {
            const transport = new UnixCdpWebSocketTransport({
              socketPath: opts.socketPath,
              requestPath: `/session/${opts.sessionToken}`,
            });
            await transport.connect(5_000);
            return createTransportBackedSession(transport, opts.artifactsDir);
          },
          runLoop: async () => {
            throw new Error("simulated loop failure");
          },
        }),
      ).rejects.toThrow("simulated loop failure");

      const frame = await server.waitForCloseFrame();
      expect(frame.code).toBe(WS_CLOSE_ABNORMAL_SESSION);
      expect(frame.reason).toBe("executor_error");
      expect(signals.listenerCount("SIGINT")).toBe(0);
      expect(signals.listenerCount("SIGTERM")).toBe(0);
    } finally {
      await server.close();
    }
  });

  test("runCliMain aborts active execution, emits close code 4000, and returns 130/143 on SIGINT/SIGTERM", async () => {
    const signalCases: readonly {
      readonly signal: "SIGINT" | "SIGTERM";
      readonly expectedExit: number;
    }[] = [
      { signal: "SIGINT", expectedExit: 130 },
      { signal: "SIGTERM", expectedExit: 143 },
    ];

    for (const tc of signalCases) {
      const server = await startMockUnixWsServer();
      const signals = new EventEmitter();
      const input = new PassThrough();
      const output = new PassThrough();
      let observedSignalAborted = false;
      try {
        const artifactsDir = join(server.dir, "artifacts");
        const holder: { session: ExecutorSession | null } = { session: null };
        const mainPromise = runCliMain({
          argv: [
            "--cdp-socket",
            server.socketPath,
            "--session-token",
            testSessionPathId,
            "--artifacts-dir",
            artifactsDir,
            "--keep-session",
          ],
          env: {},
          stdin: input,
          stdout: output,
          signalTarget: signals,
          connectUnixSocket: async (opts) => {
            const transport = new UnixCdpWebSocketTransport({
              socketPath: opts.socketPath,
              requestPath: `/session/${opts.sessionToken}`,
            });
            await transport.connect(5_000);
            holder.session = createTransportBackedSession(transport, opts.artifactsDir);
            return holder.session;
          },
        });

        // Wait for the ready banner so the loop and signal listeners are active.
        await new Promise<void>((resolve) => {
          output.once("data", () => resolve());
        });
        expect(signals.listenerCount("SIGINT")).toBe(1);
        expect(signals.listenerCount("SIGTERM")).toBe(1);

        // Start a long-running execution that records abort state onto persistent session.state.
        input.write(
          `${JSON.stringify({
            id: "hang-on-signal",
            timeout_ms: 10_000,
            code: `
              state.started = true;
              signal.addEventListener("abort", () => { state.abortedBySignal = true; }, { once: true });
              await new Promise((resolve) => setTimeout(resolve, 10_000));
              return "unreachable";
            `,
          })}\n`,
        );

        // Wait until the snippet has entered execution before sending the signal.
        const deadline = Date.now() + 3_000;
        while (holder.session?.state.started !== true && Date.now() < deadline) {
          await Bun.sleep(10);
        }
        expect(holder.session?.state.started).toBe(true);

        signals.emit(tc.signal);
        const exitCode = await mainPromise;
        observedSignalAborted = holder.session?.state.abortedBySignal === true;

        expect(exitCode).toBe(tc.expectedExit);
        expect(observedSignalAborted).toBe(true);
        const frame = await server.waitForCloseFrame();
        expect(frame.code).toBe(WS_CLOSE_ABNORMAL_SESSION);
        expect(frame.reason).toBe("signal");
        expect(signals.listenerCount("SIGINT")).toBe(0);
        expect(signals.listenerCount("SIGTERM")).toBe(0);
      } finally {
        input.end();
        await server.close();
      }
    }
  });

  test("CLI subprocess delivers close code 4000 on default EOF and SIGINT/SIGTERM, and 1000 with --keep-session", async () => {
    if (process.platform === "win32") {
      return;
    }
    const cliEntry = join(import.meta.dir, "index.ts");
    const cases: readonly {
      readonly label: string;
      readonly extraArgs: readonly string[];
      readonly trigger: "eof" | "SIGINT" | "SIGTERM";
      readonly expectedExit: number;
      readonly expectedCode: number;
      readonly expectedReason: string;
    }[] = [
      {
        label: "default EOF",
        extraArgs: [],
        trigger: "eof",
        expectedExit: 0,
        expectedCode: WS_CLOSE_ABNORMAL_SESSION,
        expectedReason: "executor_exit",
      },
      {
        label: "--keep-session EOF",
        extraArgs: ["--keep-session"],
        trigger: "eof",
        expectedExit: 0,
        expectedCode: WS_CLOSE_NORMAL,
        expectedReason: "session_kept",
      },
      {
        label: "real SIGINT",
        extraArgs: ["--keep-session"],
        trigger: "SIGINT",
        expectedExit: 130,
        expectedCode: WS_CLOSE_ABNORMAL_SESSION,
        expectedReason: "signal",
      },
      {
        label: "real SIGTERM",
        extraArgs: ["--keep-session"],
        trigger: "SIGTERM",
        expectedExit: 143,
        expectedCode: WS_CLOSE_ABNORMAL_SESSION,
        expectedReason: "signal",
      },
    ];

    for (const tc of cases) {
      const server = await startMockUnixWsServer({
        onTextMessage: handleMinimalCdpHandshakeMessage,
      });
      try {
        const proc = Bun.spawn(
          [
            process.execPath,
            "run",
            cliEntry,
            "--cdp-socket",
            server.socketPath,
            "--session-token",
            testSessionPathId,
            "--artifacts-dir",
            join(server.dir, "artifacts"),
            ...tc.extraArgs,
          ],
          {
            stdin: "pipe",
            stdout: "pipe",
            stderr: "pipe",
          },
        );

        // Wait for the ready NDJSON line so the CLI has connected and installed signal handlers.
        const reader = proc.stdout.getReader();
        let readyBuf = "";
        while (!readyBuf.includes("\n")) {
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          readyBuf += new TextDecoder().decode(value);
        }
        reader.releaseLock();
        expect(readyBuf).toContain('"ready":true');

        if (tc.trigger === "eof") {
          proc.stdin.end();
        } else {
          proc.kill(tc.trigger);
        }

        const exitCode = await proc.exited;
        const frame = await server.waitForCloseFrame();
        expect(exitCode).toBe(tc.expectedExit);
        expect(frame.masked).toBe(true);
        expect(frame.code).toBe(tc.expectedCode);
        expect(frame.reason).toBe(tc.expectedReason);
      } finally {
        await server.close();
      }
    }
  });
});

describe("output bounding, console folding & AsyncLocalStorage abort loop", () => {
  test("folds consecutive identical lines with (xN)", () => {
    expect(foldConsecutiveLines(["a", "a", "a", "b", "c", "c", "a"])).toEqual([
      "a (x3)",
      "b",
      "c (x2)",
      "a",
    ]);
  });

  test("caps total output at 10_000 chars while reserving warning and console budgets", () => {
    const hugePrimary = "X".repeat(25_000);
    const bounded = formatBoundedOutput({
      primaryOutput: hugePrimary,
      consoleLines: ["poll tick", "poll tick", "poll tick", "poll tick"],
      warnings: ["Deprecated selector used"],
      maxChars: 10_000,
    });

    expect(bounded.truncated).toBe(true);
    expect(bounded.output.length).toBeLessThanOrEqual(10_000);
    expect(bounded.output).toContain("poll tick (x4)");
    expect(bounded.output).toContain("Deprecated selector used");
    expect(bounded.output).toContain("[truncated ");
  });

  test("non-destructive timeout abort preserves state and isolates late console noise", async () => {
    const engine = new ExecutorEngine({ maxOutputChars: 10_000 });

    const r1 = await engine.execute({
      id: "exec-1",
      code: `
        state.counter = 41;
        await steps.step("seed", () => { state.counter += 1; });
        console.log("repeat-line");
        console.log("repeat-line");
        return { counter: state.counter };
      `,
    });
    expect(r1.ok).toBe(true);
    expect(r1.output).toContain('"counter": 42');
    expect(r1.output).toContain("repeat-line (x2)");
    expect(r1.steps.some((s) => s.name === "seed" && s.status === "ok")).toBe(true);

    const r2 = await engine.execute({
      id: "exec-timeout",
      timeout_ms: 60,
      code: `
        state.beforeTimeout = "preserved";
        setTimeout(() => console.log("LATE_STALE_CONSOLE"), 90);
        await new Promise((resolve) => setTimeout(resolve, 500));
        return "never";
      `,
    });
    expect(r2.ok).toBe(false);
    expect(r2.aborted).toBe(true);
    expect(r2.timed_out).toBe(true);
    expect(r2.output).toContain("persistent state preserved");

    // Wait past the stale timer, then verify state persisted and next execution output is clean.
    await Bun.sleep(110);
    const r3 = await engine.execute({
      id: "exec-3",
      code: `return { counter: state.counter, tag: state.beforeTimeout };`,
    });
    expect(r3.ok).toBe(true);
    expect(r3.output).toContain('"counter": 42');
    expect(r3.output).toContain('"tag": "preserved"');
    expect(r3.output).not.toContain("LATE_STALE_CONSOLE");
  });

  test("NDJSON loop emits ready banner, executes commands, and handles out-of-band abort", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const lines: string[] = [];
    let partial = "";
    output.setEncoding("utf8");
    output.on("data", (chunk: string) => {
      partial += chunk;
      let idx = partial.indexOf("\n");
      while (idx !== -1) {
        lines.push(partial.slice(0, idx));
        partial = partial.slice(idx + 1);
        idx = partial.indexOf("\n");
      }
    });

    const engine = new ExecutorEngine();
    const loopPromise = runNdjsonLoop(input, output, engine);

    input.write(`${JSON.stringify({ id: "req-1", code: "state.token = 'ok'; return 7;" })}\n`);
    input.write(
      `${JSON.stringify({
        id: "req-hang",
        timeout_ms: 5_000,
        code: "state.entered = true; await new Promise((r) => setTimeout(r, 4000)); return 'done';",
      })}\n`,
    );
    await Bun.sleep(40);
    input.write(`${JSON.stringify({ abort: "req-hang" })}\n`);
    input.write(`${JSON.stringify({ id: "req-after", code: "return state;" })}\n`);
    input.write(`${JSON.stringify({ shutdown: true })}\n`);
    input.end();

    await loopPromise;

    const parsed = lines.map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(parsed[0]).toEqual({ ready: true, protocol_version: EXECUTOR_PROTOCOL_VERSION });

    const res1 = parsed.find((m) => m.id === "req-1") as unknown as ExecutionResponse;
    const resHang = parsed.find((m) => m.id === "req-hang") as unknown as ExecutionResponse;
    const resAfter = parsed.find((m) => m.id === "req-after") as unknown as ExecutionResponse;

    expect(res1.ok).toBe(true);
    expect(res1.output).toBe("7");
    expect(resHang.ok).toBe(false);
    expect(resHang.aborted).toBe(true);
    expect(resHang.timed_out).toBe(false);
    expect(resAfter.ok).toBe(true);
    expect(resAfter.output).toContain('"token": "ok"');
    expect(resAfter.output).toContain('"entered": true');
  });

  test("ExecutionSteps records timings and error statuses", async () => {
    const steps = new ExecutionSteps();
    const res = await steps.step("fetch", () => "ok");
    expect(res).toBe("ok");
    await expect(
      steps.step("fail-op", () => {
        throw new Error("boom");
      }),
    ).rejects.toThrow("boom");
    expect(steps.records()).toHaveLength(2);
    expect(steps.records()[0]?.status).toBe("ok");
    expect(steps.records()[1]?.status).toBe("error");
    expect(steps.summary()).toContain("fetch:");
  });

  test("aborted execution stops async steps promptly and skips post-abort step work", async () => {
    const engine = new ExecutorEngine();
    const started = performance.now();
    const execPromise = engine.execute({
      id: "abort-step",
      timeout_ms: 5_000,
      code: `
        state.ranSecondStep = false;
        try {
          await steps.step("slow-op", () => new Promise((resolve) => setTimeout(resolve, 4_000)));
        } catch (err) {
          state.caughtName = err instanceof Error ? err.name : String(err);
          // Subsequent step after abort must reject immediately without invoking its body.
          try {
            await steps.step("after-abort", () => { state.ranSecondStep = true; });
          } catch (err2) {
            state.secondCaught = err2 instanceof Error ? err2.name : String(err2);
          }
          throw err;
        }
      `,
    });
    await Bun.sleep(40);
    expect(engine.abort("abort-step", "caller cancelled")).toBe(true);
    const res = await execPromise;
    // Allow the snippet's catch continuation one microtask turn to settle its rejected post-abort step.
    await Bun.sleep(10);
    expect(res.ok).toBe(false);
    expect(res.aborted).toBe(true);
    expect(performance.now() - started).toBeLessThan(1_000);
    expect(engine.state.caughtName).toBe("AbortError");
    expect(engine.state.secondCaught).toBe("AbortError");
    expect(engine.state.ranSecondStep).toBe(false);
  });

  test("timeout/abort disposes per-execution CDP debugger and editor helpers cleanly", async () => {
    const sentMethods: string[] = [];
    const activeListeners = new Map<string, Set<(...args: unknown[]) => void>>();
    const mockCdp = {
      on(event: string, listener: (...args: unknown[]) => void): void {
        let listeners = activeListeners.get(event);
        if (listeners === undefined) {
          listeners = new Set();
          activeListeners.set(event, listeners);
        }
        listeners.add(listener);
      },
      off(event: string, listener: (...args: unknown[]) => void): void {
        activeListeners.get(event)?.delete(listener);
      },
      async send(method: string): Promise<Record<string, unknown>> {
        sentMethods.push(method);
        return {};
      },
    } as unknown as CDPSession;

    const mockPage = {
      once(): void {},
      on(): void {},
      url: () => "http://127.0.0.1/app",
      context: () => ({
        newCDPSession: async () => mockCdp,
      }),
    } as unknown as Page;

    const cdpSessions = new WeakMap<Page, CDPSession>([[mockPage, mockCdp]]);
    const artifactsDir = mkdtempSync(join(tmpdir(), "oxi-bu-cdp-cleanup-"));
    try {
      const mockSession = {
        state: {},
        artifactsDir,
        downloadsDir: join(artifactsDir, "downloads"),
        cdpSessions,
        context: null,
        browser: null,
        ensurePage: async () => mockPage,
      } as unknown as ExecutorSession;

      const engine = new ExecutorEngine({ session: mockSession, artifactsDir });
      const res = await engine.execute({
        id: "cdp-timeout",
        timeout_ms: 50,
        code: `
          state.started = true;
          await createDebugger();
          await createEditor();
          await new Promise((resolve) => setTimeout(resolve, 4_000));
          return "never";
        `,
      });
      expect(res.ok).toBe(false);
      expect(res.aborted).toBe(true);
      expect(res.timed_out).toBe(true);
      expect(engine.state.started).toBe(true);
      expect(sentMethods).toContain("Debugger.enable");
      expect(sentMethods).toContain("Debugger.disable");
      expect(res.output).toContain("persistent state preserved");
      const retry = await engine.execute({
        id: "retry",
        code: "const dbg = await createDebugger(); await Promise.all([dbg.dispose(), dbg.dispose()]); return state.started;",
      });
      expect(retry.ok).toBe(true);
      expect(retry.output).toBe("true");
      expect(sentMethods.filter((method) => method === "Debugger.disable")).toHaveLength(2);

      let remainingListenerCount = 0;
      for (const set of activeListeners.values()) {
        remainingListenerCount += set.size;
      }
      expect(remainingListenerCount).toBe(0);
    } finally {
      rmSync(artifactsDir, { recursive: true, force: true });
    }
  });
});

describe("ARIA accessibility snapshot formatting, search & smart diff", () => {
  const sampleDom: readonly RawDomNode[] = [
    { nodeId: 1, backendNodeId: 100, nodeType: 9, nodeName: "#document" },
    {
      nodeId: 2,
      parentId: 1,
      backendNodeId: 101,
      nodeType: 1,
      nodeName: "DIV",
      localName: "div",
      attributes: ["id", "host"],
      shadowRoots: [
        {
          nodeId: 10,
          parentId: 2,
          backendNodeId: 110,
          nodeType: 11,
          nodeName: "#document-fragment",
          shadowRootType: "open",
        },
      ],
    },
    {
      nodeId: 11,
      parentId: 10,
      backendNodeId: 111,
      nodeType: 1,
      nodeName: "BUTTON",
      localName: "button",
      attributes: ["data-testid", "shadow-save"],
    },
    {
      nodeId: 12,
      parentId: 1,
      backendNodeId: 112,
      nodeType: 1,
      nodeName: "INPUT",
      localName: "input",
      attributes: ["id", "pwd", "type", "password"],
    },
  ];

  const sampleAx: readonly RawAxNode[] = [
    { nodeId: "1", role: { value: "RootWebArea" }, name: { value: "Settings" }, childIds: ["2"] },
    { nodeId: "2", role: { value: "generic" }, childIds: ["3", "4", "6"] },
    {
      nodeId: "3",
      role: { value: "heading" },
      name: { value: "Account Security" },
      properties: [{ name: "level", value: { value: 1 } }],
      childIds: ["3t"],
    },
    { nodeId: "3t", role: { value: "StaticText" }, name: { value: "Account Security" } },
    {
      nodeId: "4",
      role: { value: "textbox" },
      name: { value: "Password" },
      value: { value: "hunter2" },
      backendDOMNodeId: 112,
      properties: [{ name: "required", value: { value: true } }],
    },
    {
      nodeId: "6",
      role: { value: "button" },
      name: { value: "Save Changes" },
      backendDOMNodeId: 111,
    },
  ];

  test("flattens generic wrappers, redacts password values, tracks Shadow DOM refs, and supports outline/interactiveOnly/search", () => {
    const snap = formatAccessibilitySnapshot(sampleAx, sampleDom, {}, [
      {
        frameName: "billing",
        frameUrl: "http://127.0.0.1/iframe-child",
        axNodes: [
          {
            nodeId: "f1",
            role: { value: "button" },
            name: { value: "Confirm Invoice" },
          },
        ],
        domNodes: [],
      },
    ]);

    expect(snap.text).not.toContain("- generic");
    expect(snap.text).toContain('- heading "Account Security" [level=1]');
    expect(snap.text).toContain("[REDACTED_PASSWORD]");
    expect(snap.text).not.toContain("hunter2");
    expect(snap.text).toContain('- button "Save Changes" [ref=e2] [shadow]');
    expect(snap.text).toContain('- iframe "billing":');
    expect(snap.text).toContain('- button "Confirm Invoice" [ref=e3]');
    expect(snap.frameCount).toBe(2);
    expect(snap.shadowElementCount).toBe(1);
    expect(snap.refs.get("e2")?.testId).toBe("shadow-save");
    expect(snap.refs.get("e2")?.inShadowDom).toBe(true);

    const interactive = formatAccessibilitySnapshot(sampleAx, sampleDom, { interactiveOnly: true });
    expect(interactive.text).not.toContain("heading");
    expect(interactive.text).toContain("Save Changes");

    const outline = formatAccessibilitySnapshot(sampleAx, sampleDom, { outline: true });
    expect(outline.text).toContain('heading "Account Security"');

    const longText = Array.from({ length: 30 }, (_, i) => `line-${i + 1}`).join("\n");
    const searched = filterLinesWithContext(longText, /line-(3|27)\b/, 5);
    expect(searched).toContain("line-1");
    expect(searched).toContain("line-8");
    expect(searched).toContain("...");
    expect(searched).toContain("line-22");
    expect(searched).toContain("line-30");

    expect(normalizeSnapshotRef("@E12")).toBe("e12");
    expect(normalizeSnapshotRef("[ref=e4]")).toBe("e4");
    expect(() => normalizeSnapshotRef("bad")).toThrow();
  });

  test("createSmartDiff returns No changes, compact unified diff, or full fallback accurately", () => {
    const base = Array.from({ length: 20 }, (_, i) => `- listitem "Item ${i + 1}"`).join("\n");
    expect(createSmartDiff(base, base)).toEqual({
      kind: "unchanged",
      text: "No changes",
      changedRatio: 0,
      addedLines: 0,
      removedLines: 0,
    });

    const minorEdit = base.replace('Item 10"', 'Item 10 (updated)"');
    const diffRes = createSmartDiff(base, minorEdit);
    expect(diffRes.kind).toBe("diff");
    expect(diffRes.text).toContain("@@");
    expect(diffRes.text).toContain('-- listitem "Item 10"'.slice(1));
    expect(diffRes.text).toContain('+- listitem "Item 10 (updated)"');
    expect(diffRes.text.length).toBeLessThan(minorEdit.length);

    const fullRewrite = Array.from({ length: 20 }, (_, i) => `- row "Completely New ${i}"`).join(
      "\n",
    );
    const fullRes = createSmartDiff(base, fullRewrite);
    expect(fullRes.kind).toBe("full");
    expect(fullRes.text).toBe(fullRewrite);
  });
});

function makeSyntheticPng(width: number, height: number): Buffer {
  const png = Buffer.alloc(24);
  png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  png.writeUInt32BE(13, 8);
  png.write("IHDR", 12, "ascii");
  png.writeUInt32BE(width, 16);
  png.writeUInt32BE(height, 20);
  return png;
}

describe("visual geometry, PNG IHDR parsing & badge clamping", () => {
  test("parses PNG IHDR dimensions and rejects malformed buffers", () => {
    const png = Buffer.alloc(24);
    png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    png.writeUInt32BE(13, 8);
    png.write("IHDR", 12, "ascii");
    png.writeUInt32BE(1600, 16);
    png.writeUInt32BE(1200, 20);
    expect(readPngDimensions(png)).toEqual({ width: 1600, height: 1200 });
    expect(() => readPngDimensions(Buffer.from("not-a-png"))).toThrow();
  });

  test("clamps corner/edge badges inside viewport with zero cropped badges and skips offscreen elements", () => {
    const viewport = { width: 800, height: 600 };
    const result = computeBadgePlacements(
      [
        {
          ref: "e1",
          role: "button",
          name: "Top Left",
          elementBox: { x: 0, y: 0, width: 60, height: 24 },
          clippedBox: { x: 0, y: 0, width: 60, height: 24 },
          clippedByAncestor: false,
        },
        {
          ref: "e2",
          role: "button",
          name: "Top Right",
          elementBox: { x: 750, y: 0, width: 50, height: 24 },
          clippedBox: { x: 750, y: 0, width: 50, height: 24 },
          clippedByAncestor: false,
        },
        {
          ref: "e3",
          role: "button",
          name: "Bottom Right",
          elementBox: { x: 760, y: 580, width: 40, height: 20 },
          clippedBox: { x: 760, y: 580, width: 40, height: 20 },
          clippedByAncestor: false,
        },
        {
          ref: "e4",
          role: "button",
          name: "Fully Offscreen",
          elementBox: { x: 0, y: 1200, width: 80, height: 24 },
          clippedBox: { x: 0, y: 1200, width: 80, height: 24 },
          clippedByAncestor: false,
        },
        {
          ref: "e5",
          role: "button",
          name: "Clipped By Ancestor",
          elementBox: { x: 400, y: 20, width: 80, height: 24 },
          clippedBox: null,
          clippedByAncestor: true,
        },
      ],
      viewport,
    );

    expect(result.clippedBadgeCount).toBe(0);
    expect(result.skippedOffscreenCount).toBe(2);
    expect(result.placements).toHaveLength(3);
    for (const p of result.placements) {
      expect(p.badgeBox.x).toBeGreaterThanOrEqual(0);
      expect(p.badgeBox.y).toBeGreaterThanOrEqual(0);
      expect(p.badgeBox.x + p.badgeBox.width).toBeLessThanOrEqual(viewport.width);
      expect(p.badgeBox.y + p.badgeBox.height).toBeLessThanOrEqual(viewport.height);
    }

    const css = buildBadgeOverlayCss(result.placements);
    expect(css).toContain('[data-oxi-a11y-badge="e1"]');
    expect(css).toContain("position: fixed !important;");
    expect(css).toContain("caret-color: transparent !important;");
    expect(
      intersectRects({ x: 0, y: 0, width: 10, height: 10 }, { x: 20, y: 20, width: 5, height: 5 }),
    ).toBeNull();
  });

  test("fullPage mode translates scrolled candidates into document bounds and emits absolute overlay CSS", () => {
    const docBounds = { width: 800, height: 2200 };
    const viewportCandidates = [
      {
        ref: "e1",
        role: "button",
        name: "Above Scroll Fold",
        elementBox: { x: 24, y: -120, width: 100, height: 30 },
        clippedBox: { x: 24, y: -120, width: 100, height: 30 },
        clippedByAncestor: false,
      },
      {
        ref: "e2",
        role: "button",
        name: "Below Fold Submit",
        elementBox: { x: 40, y: 1250, width: 140, height: 32 },
        clippedBox: { x: 40, y: 1250, width: 140, height: 32 },
        clippedByAncestor: false,
      },
      {
        ref: "e3",
        role: "button",
        name: "Ancestor Clipped",
        elementBox: { x: 400, y: 20, width: 80, height: 24 },
        clippedBox: null,
        clippedByAncestor: true,
      },
    ];

    const docCandidates = translateCandidatesToDocument(viewportCandidates, { x: 0, y: 150 });
    const placed = computeBadgePlacements(docCandidates, docBounds);
    expect(placed.clippedBadgeCount).toBe(0);
    expect(placed.skippedOffscreenCount).toBe(1);
    expect(placed.placements).toHaveLength(2);
    expect(placed.placements[0]?.visibleBox.y).toBe(30);
    expect(placed.placements[1]?.visibleBox.y).toBe(1400);

    const fullCss = buildBadgeOverlayCss(placed.placements, {
      fullPage: true,
      documentSize: docBounds,
    });
    expect(fullCss).toContain("position: absolute !important;");
    expect(fullCss).toContain("left: 0 !important;");
    expect(fullCss).toContain("top: 0 !important;");
    expect(fullCss).toContain("width: 800px !important;");
    expect(fullCss).toContain("height: 2200px !important;");
    expect(fullCss).not.toContain("position: fixed !important;");
  });

  test("screenshotWithAccessibilityLabels computes fullPage document dimensions, badges, and O_NOFOLLOW writes", async () => {
    const injectedStyles: string[] = [];
    const mockCdp = {
      async send(method: string, params?: Record<string, unknown>): Promise<unknown> {
        switch (method) {
          case "DOM.enable":
          case "CSS.enable":
          case "Runtime.releaseObject":
            return {};
          case "Page.getFrameTree":
            return { frameTree: { frame: { id: "main-frame" } } };
          case "CSS.createStyleSheet":
            return { styleSheetId: "ss-1" };
          case "CSS.setStyleSheetText":
            if (typeof params?.text === "string" && params.text.length > 0) {
              injectedStyles.push(params.text);
            }
            return {};
          case "DOM.resolveNode":
            return { object: { objectId: "obj-101" } };
          case "Runtime.callFunctionOn":
            // Viewport-relative y = 1250 at scrollY = 150 -> document y = 1400 (below 600px fold).
            return {
              result: {
                value: {
                  elementBox: { x: 40, y: 1250, width: 140, height: 32 },
                  clippedBox: { x: 40, y: 1250, width: 140, height: 32 },
                  clippedByAncestor: false,
                },
              },
            };
          default:
            return {};
        }
      },
    } as unknown as CDPSession;

    const mockPage = {
      url: () => "http://127.0.0.1/dashboard",
      async evaluate(fn: (...args: unknown[]) => unknown): Promise<unknown> {
        const src = fn.toString();
        if (src.includes("devicePixelRatio")) {
          return { width: 800, height: 600, devicePixelRatio: 2, scrollX: 0, scrollY: 150 };
        }
        if (src.includes("scrollHeight")) {
          return { scrollWidth: 800, scrollHeight: 2200 };
        }
        return undefined;
      },
      async screenshot(opts?: { readonly fullPage?: boolean }): Promise<Buffer> {
        return opts?.fullPage === true
          ? makeSyntheticPng(1600, 4400)
          : makeSyntheticPng(1600, 1200);
      },
    } as unknown as Page;

    const snapshot: SnapshotResult = {
      text: '- button "Below Fold Submit" [ref=e1]',
      fullText: '- button "Below Fold Submit" [ref=e1]',
      refs: new Map([
        [
          "e1",
          {
            ref: "e1",
            role: "button",
            name: "Below Fold Submit",
            backendDOMNodeId: 101,
            frameUrl: "http://127.0.0.1/dashboard",
            inShadowDom: false,
            isUniqueId: false,
            isUniqueTestId: false,
            nthIndex: 0,
          },
        ],
      ]),
      refCount: 1,
      approxTokens: 10,
      frameCount: 1,
      shadowElementCount: 0,
    };

    const cdpSessions = new WeakMap<Page, CDPSession>([[mockPage, mockCdp]]);
    const artifactsDir = mkdtempSync(join(tmpdir(), "oxi-bu-fullpage-shot-"));
    try {
      const fullRes = await screenshotWithAccessibilityLabels(mockPage, {
        fullPage: true,
        snapshot,
        cdpSessions,
        artifactsDir,
        outputPath: "shots/full.png",
      });
      expect(fullRes.expectedPixelWidth).toBe(1600);
      expect(fullRes.expectedPixelHeight).toBe(4400);
      expect(fullRes.dprDimensionMatch).toBe(true);
      expect(fullRes.clippedBadgeCount).toBe(0);
      expect(fullRes.badges).toHaveLength(1);
      expect(fullRes.badges[0]?.visibleBox.y).toBe(1400);
      expect(fullRes.path).toBeDefined();
      if (process.platform !== "win32" && fullRes.path !== undefined) {
        expect(lstatSync(fullRes.path).mode & 0o777).toBe(0o600);
      }
      expect(injectedStyles.at(-1)).toContain("position: absolute !important;");
      expect(injectedStyles.at(-1)).toContain("height: 2200px !important;");

      // Viewport mode keeps identical viewport clipping and fixed overlay CSS.
      const vpRes = await screenshotWithAccessibilityLabels(mockPage, {
        fullPage: false,
        snapshot,
        cdpSessions,
      });
      expect(vpRes.expectedPixelWidth).toBe(1600);
      expect(vpRes.expectedPixelHeight).toBe(1200);
      expect(vpRes.dprDimensionMatch).toBe(true);
      expect(vpRes.badges).toHaveLength(0);
      expect(vpRes.skippedOffscreenCount).toBe(1);
      expect(injectedStyles.at(-1)).toContain("position: fixed !important;");
    } finally {
      rmSync(artifactsDir, { recursive: true, force: true });
    }
  });
});

function makeMockHttpResponse(opts: {
  readonly status: number;
  readonly method: string;
  readonly url: string;
  readonly headers: Record<string, string>;
  readonly bodyText?: () => Promise<string>;
}): Response {
  return {
    status: () => opts.status,
    url: () => opts.url,
    request: () => ({ method: () => opts.method }),
    headers: () => opts.headers,
    text: opts.bodyText ?? (async () => ""),
  } as unknown as Response;
}

describe("pure-DOM Markdown, cleanHTML extraction & bounded page logs", () => {
  test("converts semantic DOM tree (including Shadow roots, tables, code, lists) while stripping nav/script bloat", () => {
    const docTree: SemanticElementNode = {
      kind: "element",
      tag: "body",
      attrs: {},
      children: [
        {
          kind: "element",
          tag: "nav",
          attrs: {},
          children: [{ kind: "text", text: "NAV_NOISE_SHOULD_STRIP" }],
        },
        {
          kind: "element",
          tag: "script",
          attrs: {},
          children: [{ kind: "text", text: "SCRIPT_NOISE" }],
        },
        {
          kind: "element",
          tag: "main",
          attrs: {},
          children: [
            {
              kind: "element",
              tag: "h1",
              attrs: {},
              children: [{ kind: "text", text: "Release Notes" }],
            },
            {
              kind: "element",
              tag: "p",
              attrs: {},
              children: [
                { kind: "text", text: "Read " },
                {
                  kind: "element",
                  tag: "a",
                  attrs: { href: "/docs" },
                  children: [{ kind: "text", text: "the guide" }],
                },
                { kind: "text", text: "." },
              ],
            },
            {
              kind: "element",
              tag: "table",
              attrs: {},
              children: [
                {
                  kind: "element",
                  tag: "tr",
                  attrs: {},
                  children: [
                    {
                      kind: "element",
                      tag: "th",
                      attrs: {},
                      children: [{ kind: "text", text: "Col" }],
                    },
                    {
                      kind: "element",
                      tag: "th",
                      attrs: {},
                      children: [{ kind: "text", text: "Val" }],
                    },
                  ],
                },
                {
                  kind: "element",
                  tag: "tr",
                  attrs: {},
                  children: [
                    {
                      kind: "element",
                      tag: "td",
                      attrs: {},
                      children: [{ kind: "text", text: "a | b" }],
                    },
                    {
                      kind: "element",
                      tag: "td",
                      attrs: {},
                      children: [{ kind: "text", text: "42" }],
                    },
                  ],
                },
              ],
            },
            {
              kind: "element",
              tag: "pre",
              attrs: {},
              children: [
                {
                  kind: "element",
                  tag: "code",
                  attrs: { class: "language-rust" },
                  children: [{ kind: "text", text: "fn main() {}" }],
                },
              ],
            },
            {
              kind: "element",
              tag: "div",
              attrs: {},
              fromShadowRoot: true,
              children: [{ kind: "text", text: "Shadow Content Present" }],
            },
          ],
        },
      ],
    };

    const md = renderSemanticTreeToMarkdown(docTree, { baseUrl: "https://example.org" });
    expect(md.markdown).toContain("# Release Notes");
    expect(md.markdown).toContain("[the guide](https://example.org/docs)");
    expect(md.markdown).toContain("| Col | Val |");
    expect(md.markdown).toContain("| a \\| b | 42 |");
    expect(md.markdown).toContain("```rust\nfn main() {}\n```");
    expect(md.markdown).toContain("Shadow Content Present");
    expect(md.markdown).not.toContain("NAV_NOISE_SHOULD_STRIP");
    expect(md.markdown).not.toContain("SCRIPT_NOISE");
    expect(md.stats.shadowRootsPierced).toBeGreaterThanOrEqual(1);

    const html = renderSemanticTreeToCleanHtml(docTree);
    expect(html).toContain("<h1>Release Notes</h1>");
    expect(html).not.toContain("SCRIPT_NOISE");

    const cleanedStr = cleanHtmlString(
      '<div><!-- comment --><script>bad()</script><p style="color:red">Hi</p></div>',
    );
    expect(cleanedStr).toContain("<p>Hi</p>");
    expect(cleanedStr).not.toContain("bad()");
  });

  test("PageLogCollector enforces ring buffer capacity, folds consecutive duplicates, and filters", () => {
    const collector = new PageLogCollector(12);
    for (let i = 0; i < 15; i += 1) {
      collector.push({
        timestampMs: 1000 + i,
        pageUrl: "http://127.0.0.1/app",
        source: "console",
        level: i % 3 === 0 ? "error" : "log",
        text: i >= 12 ? "repeated-ping" : `msg-${i}`,
      });
    }
    expect(collector.all()).toHaveLength(12);
    const folded = getLatestLogs(collector, { foldConsecutive: true });
    expect(folded.at(-1)?.text).toBe("repeated-ping");
    expect(folded.at(-1)?.count).toBeGreaterThanOrEqual(2);

    const errorsOnly = getLatestLogs(collector, { level: "error" });
    expect(errorsOnly.every((e) => e.level === "error")).toBe(true);
  });

  test("preserves open dialog portals outside <main> while stripping closed, hidden, and cookie decoys", () => {
    const docTree: SemanticElementNode = {
      kind: "element",
      tag: "body",
      attrs: {},
      children: [
        {
          kind: "element",
          tag: "nav",
          attrs: {},
          children: [{ kind: "text", text: "PORTAL_NAV_NOISE" }],
        },
        {
          kind: "element",
          tag: "main",
          attrs: {},
          children: [
            {
              kind: "element",
              tag: "h1",
              attrs: {},
              children: [{ kind: "text", text: "Operations Overview" }],
            },
            {
              kind: "element",
              tag: "p",
              attrs: {},
              children: [
                { kind: "text", text: "Primary dashboard content with enough characters." },
              ],
            },
            {
              kind: "element",
              tag: "dialog",
              attrs: { open: "" },
              children: [
                {
                  kind: "element",
                  tag: "p",
                  attrs: {},
                  children: [{ kind: "text", text: "Inline Main Dialog Once" }],
                },
              ],
            },
          ],
        },
        {
          kind: "element",
          tag: "dialog",
          attrs: { open: "" },
          children: [
            {
              kind: "element",
              tag: "h2",
              attrs: {},
              children: [{ kind: "text", text: "Urgent Maintenance Advisory" }],
            },
            {
              kind: "element",
              tag: "p",
              attrs: {},
              children: [{ kind: "text", text: "Failover window begins at 14:00 UTC." }],
            },
          ],
        },
        {
          kind: "element",
          tag: "div",
          attrs: { id: "portal-root" },
          children: [
            {
              kind: "element",
              tag: "div",
              attrs: { role: "alertdialog" },
              children: [{ kind: "text", text: "Session expires in 2 minutes." }],
            },
            {
              kind: "element",
              tag: "div",
              attrs: { role: "dialog" },
              children: [{ kind: "text", text: "Portal Modal Confirmation" }],
            },
          ],
        },
        {
          kind: "element",
          tag: "dialog",
          attrs: {},
          children: [{ kind: "text", text: "CLOSED_DIALOG_SHOULD_NOT_APPEAR" }],
        },
        {
          kind: "element",
          tag: "div",
          attrs: { hidden: "" },
          children: [
            {
              kind: "element",
              tag: "div",
              attrs: { role: "dialog" },
              children: [{ kind: "text", text: "HIDDEN_PORTAL_DECOY" }],
            },
          ],
        },
        {
          kind: "element",
          tag: "div",
          attrs: { role: "dialog", "aria-hidden": "true" },
          children: [{ kind: "text", text: "ARIA_HIDDEN_PORTAL_DECOY" }],
        },
        {
          kind: "element",
          tag: "div",
          attrs: { role: "dialog", "aria-label": "Cookie consent" },
          children: [{ kind: "text", text: "COOKIE_PORTAL_DECOY" }],
        },
      ],
    };

    const md = renderSemanticTreeToMarkdown(docTree);
    expect(md.markdown).toContain("# Operations Overview");
    expect(md.markdown).toContain("## Urgent Maintenance Advisory");
    expect(md.markdown).toContain("Failover window begins at 14:00 UTC.");
    expect(md.markdown).toContain("Session expires in 2 minutes.");
    expect(md.markdown).toContain("Portal Modal Confirmation");
    expect(md.markdown.split("Inline Main Dialog Once")).toHaveLength(2);
    expect(md.markdown).not.toContain("PORTAL_NAV_NOISE");
    expect(md.markdown).not.toContain("CLOSED_DIALOG_SHOULD_NOT_APPEAR");
    expect(md.markdown).not.toContain("HIDDEN_PORTAL_DECOY");
    expect(md.markdown).not.toContain("ARIA_HIDDEN_PORTAL_DECOY");
    expect(md.markdown).not.toContain("COOKIE_PORTAL_DECOY");
  });

  test("renders ARIA role=grid, role=table, and role=treegrid as GFM tables and falls back when empty", () => {
    const gridTree: SemanticElementNode = {
      kind: "element",
      tag: "body",
      attrs: {},
      children: [
        {
          kind: "element",
          tag: "div",
          attrs: { role: "grid", "aria-label": "Deployments" },
          children: [
            {
              kind: "element",
              tag: "div",
              attrs: { role: "rowgroup" },
              children: [
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "row" },
                  children: [
                    {
                      kind: "element",
                      tag: "div",
                      attrs: { role: "columnheader" },
                      children: [{ kind: "text", text: "Service" }],
                    },
                    {
                      kind: "element",
                      tag: "div",
                      attrs: { role: "columnheader" },
                      children: [{ kind: "text", text: "Status" }],
                    },
                  ],
                },
              ],
            },
            {
              kind: "element",
              tag: "div",
              attrs: { id: "grid-body" },
              children: [
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "row" },
                  children: [
                    {
                      kind: "element",
                      tag: "div",
                      attrs: { role: "rowheader" },
                      children: [{ kind: "text", text: "edge-api" }],
                    },
                    {
                      kind: "element",
                      tag: "div",
                      attrs: { role: "gridcell" },
                      children: [{ kind: "text", text: "Healthy | Primary" }],
                    },
                  ],
                },
              ],
            },
          ],
        },
        {
          kind: "element",
          tag: "div",
          attrs: { role: "table" },
          children: [
            {
              kind: "element",
              tag: "div",
              attrs: { role: "row" },
              children: [
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "columnheader" },
                  children: [{ kind: "text", text: "Key" }],
                },
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "columnheader" },
                  children: [{ kind: "text", text: "Value" }],
                },
              ],
            },
            {
              kind: "element",
              tag: "div",
              attrs: { role: "row" },
              children: [
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "cell" },
                  children: [{ kind: "text", text: "region" }],
                },
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "cell" },
                  children: [{ kind: "text", text: "eu-central-1" }],
                },
              ],
            },
          ],
        },
        {
          kind: "element",
          tag: "div",
          attrs: { role: "treegrid" },
          children: [
            {
              kind: "element",
              tag: "div",
              attrs: { role: "row" },
              children: [
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "columnheader" },
                  children: [{ kind: "text", text: "Node" }],
                },
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "columnheader" },
                  children: [{ kind: "text", text: "State" }],
                },
              ],
            },
            {
              kind: "element",
              tag: "div",
              attrs: { role: "row" },
              children: [
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "gridcell" },
                  children: [{ kind: "text", text: "worker-1" }],
                },
                {
                  kind: "element",
                  tag: "div",
                  attrs: { role: "gridcell" },
                  children: [{ kind: "text", text: "ready" }],
                },
              ],
            },
          ],
        },
        {
          kind: "element",
          tag: "div",
          attrs: { role: "grid" },
          children: [
            {
              kind: "element",
              tag: "p",
              attrs: {},
              children: [{ kind: "text", text: "Fallback empty grid notice" }],
            },
          ],
        },
      ],
    };

    const md = renderSemanticTreeToMarkdown(gridTree);
    expect(md.stats.tables).toBe(3);
    expect(md.markdown).toContain("| Service | Status |");
    expect(md.markdown).toContain("| edge-api | Healthy \\| Primary |");
    expect(md.markdown).toContain("| Key | Value |");
    expect(md.markdown).toContain("| region | eu-central-1 |");
    expect(md.markdown).toContain("| Node | State |");
    expect(md.markdown).toContain("| worker-1 | ready |");
    expect(md.markdown).toContain("Fallback empty grid notice");
  });

  test("extracts visible child iframes in getPageMarkdown and getCleanHTML while ignoring hidden, detached, and inaccessible frames", async () => {
    const mainTree: SemanticElementNode = {
      kind: "element",
      tag: "body",
      attrs: {},
      children: [
        {
          kind: "element",
          tag: "main",
          attrs: {},
          children: [
            {
              kind: "element",
              tag: "h1",
              attrs: {},
              children: [{ kind: "text", text: "Host Page Title" }],
            },
            {
              kind: "element",
              tag: "p",
              attrs: {},
              children: [{ kind: "text", text: "Main frame body content for extraction." }],
            },
          ],
        },
      ],
    };

    const childTree: SemanticElementNode = {
      kind: "element",
      tag: "body",
      attrs: {},
      children: [
        {
          kind: "element",
          tag: "h2",
          attrs: {},
          children: [{ kind: "text", text: "Cross-Origin Billing Widget" }],
        },
        {
          kind: "element",
          tag: "table",
          attrs: {},
          children: [
            {
              kind: "element",
              tag: "tr",
              attrs: {},
              children: [
                {
                  kind: "element",
                  tag: "th",
                  attrs: {},
                  children: [{ kind: "text", text: "Plan" }],
                },
                {
                  kind: "element",
                  tag: "th",
                  attrs: {},
                  children: [{ kind: "text", text: "Price" }],
                },
              ],
            },
            {
              kind: "element",
              tag: "tr",
              attrs: {},
              children: [
                {
                  kind: "element",
                  tag: "td",
                  attrs: {},
                  children: [{ kind: "text", text: "Pro" }],
                },
                {
                  kind: "element",
                  tag: "td",
                  attrs: {},
                  children: [{ kind: "text", text: "$49" }],
                },
              ],
            },
          ],
        },
      ],
    };

    const mainFrame = {
      isDetached: () => false,
      url: () => "http://127.0.0.1:4100/host",
      name: () => "",
    } as unknown as Frame;

    const visibleChildFrame = {
      isDetached: () => false,
      url: () => "http://127.0.0.1:4200/widget?token=secret99",
      name: () => "billing-frame",
      frameElement: async () => ({
        evaluate: async () => ({
          visible: true,
          title: "Billing Frame",
          src: "http://127.0.0.1:4200/widget?token=secret99",
        }),
        dispose: async () => {},
      }),
      evaluate: async () => ({
        tree: childTree,
        title: "Cross-Origin Billing",
        url: "http://127.0.0.1:4200/widget?token=secret99",
      }),
    } as unknown as Frame;

    const hiddenChildFrame = {
      isDetached: () => false,
      url: () => "http://127.0.0.1:4200/hidden-tracker",
      name: () => "tracker",
      frameElement: async () => ({
        evaluate: async () => ({ visible: false, title: "", src: "" }),
        dispose: async () => {},
      }),
      evaluate: async () => ({
        tree: {
          kind: "element",
          tag: "body",
          attrs: {},
          children: [{ kind: "text", text: "HIDDEN_IFRAME_DECOY" }],
        } satisfies SemanticElementNode,
        title: "Tracker",
        url: "http://127.0.0.1:4200/hidden-tracker",
      }),
    } as unknown as Frame;

    const detachedChildFrame = {
      isDetached: () => true,
      url: () => "http://127.0.0.1:4200/detached",
      name: () => "detached",
      evaluate: async () => {
        throw new Error("should not evaluate detached frame");
      },
    } as unknown as Frame;

    const throwingChildFrame = {
      isDetached: () => false,
      url: () => "http://127.0.0.1:4200/blocked",
      name: () => "blocked",
      frameElement: async () => null,
      evaluate: async () => {
        throw new Error("Execution context was destroyed");
      },
    } as unknown as Frame;

    const blankEmptyFrame = {
      isDetached: () => false,
      url: () => "about:blank",
      name: () => "",
      frameElement: async () => null,
      evaluate: async () => ({
        tree: {
          kind: "element",
          tag: "body",
          attrs: {},
          children: [],
        } satisfies SemanticElementNode,
        title: "",
        url: "about:blank",
      }),
    } as unknown as Frame;

    const mockPage = {
      mainFrame: () => mainFrame,
      frames: () => [
        mainFrame,
        visibleChildFrame,
        hiddenChildFrame,
        detachedChildFrame,
        throwingChildFrame,
        blankEmptyFrame,
      ],
      evaluate: async () => ({
        tree: mainTree,
        title: "Host Page",
        url: "http://127.0.0.1:4100/host",
      }),
    } as unknown as Page;

    const md = await getPageMarkdown(mockPage);
    expect(md.markdown).toContain("# Host Page Title");
    expect(md.markdown).toContain("## Embedded Frame: Cross-Origin Billing");
    expect(md.markdown).toContain("## Cross-Origin Billing Widget");
    expect(md.markdown).toContain("| Pro | $49 |");
    expect(md.markdown).not.toContain("HIDDEN_IFRAME_DECOY");
    expect(md.stats.headings).toBe(2);
    expect(md.stats.tables).toBe(1);

    const truncatedMd = await getPageMarkdown(mockPage, { maxChars: 90 });
    expect(truncatedMd.markdown.length).toBeLessThanOrEqual(90);
    expect(truncatedMd.markdown).toContain("...[truncated]");

    const cleanHtml = await getCleanHTML(mockPage);
    expect(cleanHtml).toContain("<h1>Host Page Title</h1>");
    expect(cleanHtml).toContain(
      '<iframe title="Cross-Origin Billing" src="http://127.0.0.1:4200/widget?token=[REDACTED]">',
    );
    expect(cleanHtml).toContain("<h2>Cross-Origin Billing Widget</h2>");
    expect(cleanHtml).not.toContain("secret99");
    expect(cleanHtml).not.toContain("HIDDEN_IFRAME_DECOY");

    // Selector-scoped calls stay scoped strictly to the main frame selector.
    const scopedMd = await getPageMarkdown(mockPage, { selector: "main" });
    expect(scopedMd.markdown).not.toContain("Cross-Origin Billing Widget");
    const scopedHtml = await getCleanHTML(mockPage, { selector: "main" });
    expect(scopedHtml).not.toContain("<iframe");
  });

  test("PageLogCollector captures bounded scrubbed HTTP >= 400 response bodies and flushes cleanly in ExecutorEngine", async () => {
    const collector = new PageLogCollector(20);
    const pageEmitter = new EventEmitter();
    const mockPage = Object.assign(pageEmitter, {
      url: () => "http://127.0.0.1/checkout",
      isClosed: () => false,
    }) as unknown as Page;

    collector.attachPage(mockPage);

    const syntheticPat = ["ghp", "_", "1234567890abcdef1234567890"].join("");

    // 1. 503 JSON error with embedded secrets
    pageEmitter.emit(
      "response",
      makeMockHttpResponse({
        status: 503,
        method: "POST",
        url: "http://127.0.0.1/api/checkout?api_key=leak-me",
        headers: { "content-type": "application/json; charset=utf-8", "content-length": "120" },
        bodyText: async () => {
          await Bun.sleep(10);
          return JSON.stringify({
            error: "upstream_unavailable",
            retryAfterMs: 500,
            debugAuth: `Bearer topsecret-abc123 ${syntheticPat}`,
          });
        },
      }),
    );

    // 2. 422 problem+json error
    pageEmitter.emit(
      "response",
      makeMockHttpResponse({
        status: 422,
        method: "PUT",
        url: "http://127.0.0.1/api/order",
        headers: { "Content-Type": "application/problem+json", "Content-Length": "52" },
        bodyText: async () => '{"title":"Invalid quantity","detail":"must be >= 1"}',
      }),
    );

    // 3. Oversized 500 plain-text body (> 2048 chars)
    pageEmitter.emit(
      "response",
      makeMockHttpResponse({
        status: 500,
        method: "GET",
        url: "http://127.0.0.1/api/huge-error",
        headers: { "content-type": "text/plain", "content-length": "4004" },
        bodyText: async () => `ERR:${"A".repeat(4_000)}`,
      }),
    );

    // 4. Binary 500 response should NOT read body
    let binaryReadAttempted = false;
    pageEmitter.emit(
      "response",
      makeMockHttpResponse({
        status: 500,
        method: "GET",
        url: "http://127.0.0.1/assets/broken.png",
        headers: { "content-type": "image/png", "content-length": "10" },
        bodyText: async () => {
          binaryReadAttempted = true;
          return "binary-png";
        },
      }),
    );

    // 5. Throwing res.text() is ignored gracefully while preserving status log
    pageEmitter.emit(
      "response",
      makeMockHttpResponse({
        status: 502,
        method: "GET",
        url: "http://127.0.0.1/api/closed",
        headers: { "content-type": "application/json", "content-length": "16" },
        bodyText: async () => {
          throw new Error("Protocol error: No resource with given identifier found");
        },
      }),
    );

    // 6. 200 OK is ignored
    pageEmitter.emit(
      "response",
      makeMockHttpResponse({
        status: 200,
        method: "GET",
        url: "http://127.0.0.1/api/ok",
        headers: { "content-type": "application/json", "content-length": "11" },
        bodyText: async () => '{"ok":true}',
      }),
    );

    await collector.flushPendingBodies(250);
    const logs = getLatestLogs(collector);
    expect(logs).toHaveLength(5);

    const err503 = logs[0];
    expect(err503?.status).toBe(503);
    expect(err503?.method).toBe("POST");
    expect(err503?.level).toBe("error");
    expect(err503?.requestUrl).toContain("api_key=[REDACTED]");
    expect(err503?.requestUrl).not.toContain("leak-me");
    expect(err503?.responseBody).toContain('"error":"upstream_unavailable"');
    expect(err503?.responseBody).toContain("Bearer [REDACTED]");
    expect(err503?.responseBody).toContain("[REDACTED_TOKEN]");
    expect(err503?.responseBody).not.toContain("topsecret-abc123");
    expect(err503?.responseBody).not.toContain(syntheticPat);
    expect(err503?.text).toContain("HTTP 503 | body:");

    const err422 = logs[1];
    expect(err422?.status).toBe(422);
    expect(err422?.level).toBe("warn");
    expect(err422?.responseBody).toContain("Invalid quantity");

    const errHuge = logs[2];
    expect(errHuge?.responseBody).toBeDefined();
    expect(errHuge?.responseBody?.length ?? 0).toBeLessThanOrEqual(2_048);
    expect(errHuge?.responseBody?.endsWith("...[truncated]")).toBe(true);

    const errBinary = logs[3];
    expect(binaryReadAttempted).toBe(false);
    expect(errBinary?.responseBody).toBeUndefined();

    const errClosed = logs[4];
    expect(errClosed?.status).toBe(502);
    expect(errClosed?.responseBody).toBeUndefined();

    // Verify bounded flush does not hang on a stuck body read.
    pageEmitter.emit(
      "response",
      makeMockHttpResponse({
        status: 504,
        method: "GET",
        url: "http://127.0.0.1/api/stuck",
        headers: { "content-type": "application/json", "content-length": "16" },
        bodyText: () => new Promise<string>(() => {}),
      }),
    );
    const t0 = performance.now();
    await collector.flushPendingBodies(35);
    expect(performance.now() - t0).toBeLessThan(200);

    // Verify ExecutorEngine getLatestLogs() automatically flushes pending 503 JSON bodies.
    const artifactsDir = mkdtempSync(join(tmpdir(), "oxi-bu-logs-exec-"));
    try {
      const execPageEmitter = new EventEmitter();
      const execMockCdp = {
        send: async () => ({}),
        on: () => {},
        off: () => {},
      } as unknown as CDPSession;
      const execMockPage = Object.assign(execPageEmitter, {
        url: () => "http://127.0.0.1/app",
        isClosed: () => false,
        context: () => ({ newCDPSession: async () => execMockCdp }),
      }) as unknown as Page;
      const execMockContext = {
        pages: () => [execMockPage],
        newPage: async () => execMockPage,
        on: () => {},
      } as unknown as BrowserContext;
      const execMockBrowser = {
        close: async () => {},
      } as unknown as Browser;
      const execSession = new ExecutorSession({
        browser: execMockBrowser,
        context: execMockContext,
        page: execMockPage,
        artifactsDir,
      });
      execSession.cdpSessions.set(execMockPage, execMockCdp);

      const engine = new ExecutorEngine({ session: execSession, artifactsDir });
      execPageEmitter.emit(
        "response",
        makeMockHttpResponse({
          status: 503,
          method: "POST",
          url: "http://127.0.0.1/api/submit",
          headers: { "content-type": "application/json", "content-length": "45" },
          bodyText: async () => {
            await Bun.sleep(25);
            return '{"code":"RETRY_LATER","detail":"maintenance"}';
          },
        }),
      );
      const res = await engine.execute({
        id: "logs-flush",
        code: "return await getLatestLogs();",
      });
      expect(res.ok).toBe(true);
      expect(res.output).toContain("RETRY_LATER");
      expect(res.output).toContain("HTTP 503 | body:");
    } finally {
      rmSync(artifactsDir, { recursive: true, force: true });
    }
  });
});

describe("Round 1 executor quality regressions (issue #67)", () => {
  test("screenshot helpers accept contained absolute paths while blocking external absolute paths and symlink escapes", async () => {
    const root = mkdtempSync(join(tmpdir(), "oxi-bu-abs-shot-root-"));
    const outside = mkdtempSync(join(tmpdir(), "oxi-bu-abs-shot-out-"));
    try {
      const mockCdp = {
        async send(method: string): Promise<unknown> {
          if (method === "Page.getFrameTree") {
            return { frameTree: { frame: { id: "main-frame" } } };
          }
          if (method === "CSS.createStyleSheet") {
            return { styleSheetId: "ss-abs" };
          }
          return {};
        },
      } as unknown as CDPSession;
      const mockPage = {
        url: () => "http://127.0.0.1/app",
        evaluate: async () => ({
          width: 800,
          height: 600,
          devicePixelRatio: 1,
          scrollX: 0,
          scrollY: 0,
        }),
        screenshot: async () => makeSyntheticPng(800, 600),
      } as unknown as Page;
      const cdpSessions = new WeakMap<Page, CDPSession>([[mockPage, mockCdp]]);

      const containedAbs = resolveContainedArtifactPath(root, "shots/t6_clean.png");
      // Direct security.ts contract remains strictly relative-only.
      expect(() => resolveContainedArtifactPath(root, containedAbs)).toThrow(
        /escapes session boundary/,
      );

      // Screenshot helper accepts the contained absolute path returned by resolveArtifactPath().
      const saved = await captureCleanScreenshot(mockPage, {
        artifactsDir: root,
        outputPath: containedAbs,
        cdpSessions,
      });
      expect(saved.path).toBe(containedAbs);
      expect(readFileSync(containedAbs).byteLength).toBe(24);
      if (process.platform !== "win32") {
        expect(lstatSync(containedAbs).mode & 0o777).toBe(0o600);
      }

      // External absolute paths, traversal, root itself, and symlink escapes stay strictly blocked.
      symlinkSync(outside, join(root, "escape-dir"));
      symlinkSync(join(outside, "dangling.png"), join(root, "dangling.png"));
      const rejectedPaths = [
        "/etc/passwd",
        join(outside, "escape.png"),
        join(root, "..", "escape.png"),
        root,
        join(root, "escape-dir", "victim.png"),
        join(root, "dangling.png"),
      ];
      for (const badPath of rejectedPaths) {
        await expect(
          captureCleanScreenshot(mockPage, {
            artifactsDir: root,
            outputPath: badPath,
            cdpSessions,
          }),
        ).rejects.toThrow(/escapes session boundary/);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  test("serializeValueForOutput and ExecutorEngine compact Buffers/Uint8Arrays and serialize Maps/Sets without mutating live JS objects", async () => {
    expect(serializeValueForOutput(Buffer.alloc(51_200))).toBe("[Buffer 51200 bytes]");
    expect(serializeValueForOutput(new Uint8Array(12))).toBe("[Buffer 12 bytes]");

    const complex = {
      path: "/tmp/shot.png",
      buffer: Buffer.alloc(65_536),
      bytes: new Uint8Array([1, 2, 3]),
      refs: new Map<string, unknown>([["e1", { role: "button", raw: Buffer.from("abc") }]]),
      tags: new Set<unknown>(["clean", Buffer.from("xy")]),
      when: new Date("2026-12-25T00:00:00.000Z"),
    };
    const serialized = serializeValueForOutput(complex);
    expect(serialized).toContain('"[Buffer 65536 bytes]"');
    expect(serialized).toContain('"[Buffer 3 bytes]"');
    expect(serialized).toContain('"[Buffer 2 bytes]"');
    expect(serialized).toContain('"role": "button"');
    expect(serialized).toContain('"clean"');
    expect(serialized).toContain("2026-12-25T00:00:00.000Z");
    expect(serialized).not.toContain('"type": "Buffer"');
    expect(serialized.length).toBeLessThan(500);

    const engine = new ExecutorEngine({ maxOutputChars: 10_000 });
    const execRes = await engine.execute({
      id: "serialize-buffer-map-set",
      code: `
        const buf = Buffer.alloc(60_000, 0x41);
        state.liveIsBuffer = Buffer.isBuffer(buf) && buf.byteLength === 60_000;
        const refs = new Map([["e1", { ref: "e1", role: "button", name: "Submit" }]]);
        const tags = new Set(["a11y", "clean"]);
        return { buffer: buf, refs, tags };
      `,
    });
    expect(execRes.ok).toBe(true);
    expect(execRes.truncated).toBe(false);
    expect(execRes.output).toContain('"[Buffer 60000 bytes]"');
    expect(execRes.output).toContain('"Submit"');
    expect(execRes.output).toContain('"a11y"');
    expect(execRes.output).not.toContain('"type": "Buffer"');
    expect(engine.state.liveIsBuffer).toBe(true);
  });

  test("screenshotWithAccessibilityLabels hides scrollbars via CDP CSS before measuring viewport and element boxes", async () => {
    const timeline: string[] = [];
    let createCount = 0;
    let scrollbarsHidden = false;

    const mockCdp = {
      async send(method: string, params?: Record<string, unknown>): Promise<unknown> {
        switch (method) {
          case "DOM.enable":
          case "CSS.enable":
          case "Runtime.releaseObject":
            return {};
          case "Page.getFrameTree":
            return { frameTree: { frame: { id: "main-frame" } } };
          case "CSS.createStyleSheet":
            createCount += 1;
            timeline.push("createStyleSheet");
            return { styleSheetId: "ss-single" };
          case "CSS.setStyleSheetText": {
            const text = typeof params?.text === "string" ? params.text : "";
            expect(params?.styleSheetId).toBe("ss-single");
            if (text.length === 0) {
              scrollbarsHidden = false;
              timeline.push("clearStyleSheet");
            } else if (text.includes("[data-oxi-a11y-badge=")) {
              scrollbarsHidden = true;
              timeline.push("setOverlayCss");
            } else if (text.includes("scrollbar-width: none")) {
              scrollbarsHidden = true;
              timeline.push("setCleanCss");
            }
            return {};
          }
          case "DOM.resolveNode":
            timeline.push(`resolveNode:hidden=${String(scrollbarsHidden)}`);
            return { object: { objectId: "obj-edge-tr" } };
          case "Runtime.callFunctionOn": {
            timeline.push(`measureBox:hidden=${String(scrollbarsHidden)}`);
            // Simulate a position:fixed; right:0 button shifting 15px right when scrollbars hide.
            const x = scrollbarsHidden ? 740 : 725;
            return {
              result: {
                value: {
                  elementBox: { x, y: 0, width: 60, height: 28 },
                  clippedBox: { x, y: 0, width: 60, height: 28 },
                  clippedByAncestor: false,
                },
              },
            };
          }
          default:
            return {};
        }
      },
    } as unknown as CDPSession;

    const mockPage = {
      url: () => "http://127.0.0.1/dashboard",
      async evaluate(fn: (...args: unknown[]) => unknown): Promise<unknown> {
        const src = fn.toString();
        if (src.includes("devicePixelRatio")) {
          timeline.push(`readViewportMetrics:hidden=${String(scrollbarsHidden)}`);
          return { width: 800, height: 600, devicePixelRatio: 1, scrollX: 0, scrollY: 0 };
        }
        if (src.includes("data-oxi-a11y-overlay")) {
          timeline.push(src.includes("appendChild") ? "injectOverlay" : "removeOverlay");
        }
        return undefined;
      },
      async screenshot(): Promise<Buffer> {
        timeline.push("screenshot");
        return makeSyntheticPng(800, 600);
      },
    } as unknown as Page;

    const snapshot: SnapshotResult = {
      text: '- button "Edge TR" [ref=e1]',
      fullText: '- button "Edge TR" [ref=e1]',
      refs: new Map([
        [
          "e1",
          {
            ref: "e1",
            role: "button",
            name: "Edge TR",
            backendDOMNodeId: 201,
            frameUrl: "http://127.0.0.1/dashboard",
            inShadowDom: false,
            isUniqueId: false,
            isUniqueTestId: false,
            nthIndex: 0,
          },
        ],
      ]),
      refCount: 1,
      approxTokens: 8,
      frameCount: 1,
      shadowElementCount: 0,
    };

    const res = await screenshotWithAccessibilityLabels(mockPage, {
      snapshot,
      cdpSessions: new WeakMap<Page, CDPSession>([[mockPage, mockCdp]]),
    });

    expect(createCount).toBe(1);
    expect(res.badges).toHaveLength(1);
    expect(res.badges[0]?.visibleBox.x).toBe(740);
    expect(timeline.indexOf("setCleanCss")).toBeGreaterThan(-1);
    expect(timeline.indexOf("setCleanCss")).toBeLessThan(
      timeline.indexOf("readViewportMetrics:hidden=true"),
    );
    expect(timeline.indexOf("setCleanCss")).toBeLessThan(
      timeline.indexOf("measureBox:hidden=true"),
    );
    expect(timeline.indexOf("measureBox:hidden=true")).toBeLessThan(
      timeline.indexOf("setOverlayCss"),
    );
    expect(timeline.indexOf("setOverlayCss")).toBeLessThan(timeline.indexOf("screenshot"));
    expect(timeline.indexOf("screenshot")).toBeLessThan(timeline.indexOf("clearStyleSheet"));
  });

  test("formatAccessibilitySnapshot preserves role=alert, role=status, and role=log containers with visible children", () => {
    const axNodes: readonly RawAxNode[] = [
      {
        nodeId: "root",
        role: { value: "RootWebArea" },
        name: { value: "Checkout" },
        childIds: ["a1", "s1", "l1", "s-empty"],
      },
      {
        nodeId: "a1",
        role: { value: "alert" },
        name: { value: "" },
        childIds: ["a1-t"],
      },
      {
        nodeId: "a1-t",
        role: { value: "StaticText" },
        name: { value: "Service temporarily unavailable" },
      },
      {
        nodeId: "s1",
        role: { value: "status" },
        name: { value: "" },
        childIds: ["s1-wrap"],
      },
      {
        nodeId: "s1-wrap",
        role: { value: "generic" },
        childIds: ["s1-t"],
      },
      {
        nodeId: "s1-t",
        role: { value: "StaticText" },
        name: { value: "Draft saved" },
      },
      {
        nodeId: "l1",
        role: { value: "log" },
        name: { value: "" },
        childIds: ["l1-t"],
      },
      {
        nodeId: "l1-t",
        role: { value: "StaticText" },
        name: { value: "Connected to stream" },
      },
      {
        nodeId: "s-empty",
        role: { value: "status" },
        name: { value: "" },
        childIds: [],
      },
    ];

    const snap = formatAccessibilitySnapshot(axNodes);
    expect(snap.text).toContain('  - alert\n    - text: "Service temporarily unavailable"');
    expect(snap.text).toContain('  - status\n    - text: "Draft saved"');
    expect(snap.text).toContain('  - log\n    - text: "Connected to stream"');
    // Empty unnamed status shell with zero visible children is omitted.
    expect(snap.text.split("- status")).toHaveLength(2);

    const interactiveOnly = formatAccessibilitySnapshot(axNodes, [], { interactiveOnly: true });
    expect(interactiveOnly.text).not.toContain("- alert");
    expect(interactiveOnly.text).not.toContain("- status");
  });
});

interface MockDaemonServer {
  readonly dir: string;
  readonly socketPath: string;
  readonly received: Record<string, unknown>[];
  close(): Promise<void>;
}

async function startMockDaemonControlServer(
  handler: (request: Record<string, unknown>) => Record<string, unknown>,
): Promise<MockDaemonServer> {
  const dir = mkdtempSync(join(tmpdir(), "oxi-ctrl-"));
  const socketPath = join(dir, "daemon.sock");
  const received: Record<string, unknown>[] = [];
  const activeSockets = new Set<Socket>();

  const server = createServer((socket: Socket) => {
    activeSockets.add(socket);
    socket.on("close", () => {
      activeSockets.delete(socket);
    });
    let buffer = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      buffer += chunk;
      let nl = buffer.indexOf("\n");
      while (nl !== -1) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (line.length > 0) {
          const parsed = JSON.parse(line) as Record<string, unknown>;
          received.push(parsed);
          const reply = handler(parsed);
          socket.write(`${JSON.stringify(reply)}\n`);
        }
        nl = buffer.indexOf("\n");
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(socketPath, resolve));
  return {
    dir,
    socketPath,
    received,
    async close(): Promise<void> {
      for (const sock of activeSockets) {
        sock.destroy();
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe("batched measureSnapshotCandidates (issue #85)", () => {
  test("pipelines bounded batches concurrently, preserves e1..eN order under out-of-order latency, skips detached nodes, and releases objects", async () => {
    const totalRefs = 40;
    const maxLabels = 30;
    const detachedBackendIds = new Set([103, 117, 128]);
    const hiddenBackendIds = new Set([105, 121]);

    let inFlight = 0;
    let maxInFlight = 0;
    const releasedObjectIds = new Set<string>();
    const resolvedObjectIds = new Set<string>();

    const mockCdp = {
      async send(method: string, params?: Record<string, unknown>): Promise<unknown> {
        switch (method) {
          case "DOM.enable":
          case "CSS.enable":
          case "CSS.setStyleSheetText":
            return {};
          case "Page.getFrameTree":
            return { frameTree: { frame: { id: "main-frame" } } };
          case "CSS.createStyleSheet":
            return { styleSheetId: "ss-batch" };
          case "DOM.resolveNode": {
            const backendNodeId = Number(params?.backendNodeId ?? 0);
            inFlight += 1;
            if (inFlight > maxInFlight) {
              maxInFlight = inFlight;
            }
            // Deliberately invert delay so earlier elements finish AFTER later ones in each batch.
            const delayMs = (totalRefs - (backendNodeId - 100)) % 7;
            await Bun.sleep(delayMs);
            inFlight -= 1;
            if (detachedBackendIds.has(backendNodeId)) {
              throw new Error("Could not find node with given id");
            }
            const objectId = `obj-${backendNodeId}`;
            resolvedObjectIds.add(objectId);
            return { object: { objectId } };
          }
          case "Runtime.callFunctionOn": {
            const objectId = String(params?.objectId ?? "");
            const backendNodeId = Number(objectId.replace("obj-", ""));
            if (hiddenBackendIds.has(backendNodeId)) {
              return { result: { value: null } };
            }
            const idx = backendNodeId - 101;
            const col = idx % 8;
            const row = Math.floor(idx / 8);
            const box = { x: 10 + col * 95, y: 10 + row * 40, width: 80, height: 24 };
            return {
              result: {
                value: {
                  elementBox: box,
                  clippedBox: box,
                  clippedByAncestor: false,
                },
              },
            };
          }
          case "Runtime.releaseObject": {
            const objectId = String(params?.objectId ?? "");
            releasedObjectIds.add(objectId);
            return {};
          }
          default:
            return {};
        }
      },
    } as unknown as CDPSession;

    const mockPage = {
      url: () => "http://127.0.0.1/grid",
      async evaluate(fn: (...args: unknown[]) => unknown): Promise<unknown> {
        if (fn.toString().includes("devicePixelRatio")) {
          return { width: 800, height: 600, devicePixelRatio: 1, scrollX: 0, scrollY: 0 };
        }
        return undefined;
      },
      async screenshot(): Promise<Buffer> {
        return makeSyntheticPng(800, 600);
      },
    } as unknown as Page;

    const refs = new Map<
      string,
      {
        readonly ref: string;
        readonly role: string;
        readonly name: string;
        readonly backendDOMNodeId: number;
        readonly frameUrl: string;
        readonly inShadowDom: boolean;
        readonly isUniqueId: boolean;
        readonly isUniqueTestId: boolean;
        readonly nthIndex: number;
      }
    >();
    const expectedRefs: string[] = [];
    for (let i = 1; i <= totalRefs; i += 1) {
      const ref = `e${i}`;
      const backendDOMNodeId = 100 + i;
      refs.set(ref, {
        ref,
        role: "button",
        name: `Button ${i}`,
        backendDOMNodeId,
        frameUrl: "http://127.0.0.1/grid",
        inShadowDom: false,
        isUniqueId: false,
        isUniqueTestId: false,
        nthIndex: 0,
      });
      if (
        !detachedBackendIds.has(backendDOMNodeId) &&
        !hiddenBackendIds.has(backendDOMNodeId) &&
        expectedRefs.length < maxLabels
      ) {
        expectedRefs.push(ref);
      }
    }

    const snapshot: SnapshotResult = {
      text: "",
      fullText: "",
      refs,
      refCount: refs.size,
      approxTokens: 100,
      frameCount: 1,
      shadowElementCount: 0,
    };

    const res = await screenshotWithAccessibilityLabels(mockPage, {
      snapshot,
      maxLabels,
      cdpSessions: new WeakMap<Page, CDPSession>([[mockPage, mockCdp]]),
    });

    expect(maxInFlight).toBeGreaterThan(1);
    expect(maxInFlight).toBeLessThanOrEqual(24);
    expect(res.badges.map((b) => b.ref)).toEqual(expectedRefs);
    expect(res.clippedBadgeCount).toBe(0);
    expect(releasedObjectIds).toEqual(resolvedObjectIds);
  });

  test("honors AbortSignal between measurement batches and releases resolved handles", async () => {
    const controller = new AbortController();
    let resolveCount = 0;
    const released = new Set<string>();

    const mockCdp = {
      async send(method: string, params?: Record<string, unknown>): Promise<unknown> {
        switch (method) {
          case "DOM.enable":
          case "CSS.enable":
          case "CSS.setStyleSheetText":
            return {};
          case "Page.getFrameTree":
            return { frameTree: { frame: { id: "main-frame" } } };
          case "CSS.createStyleSheet":
            return { styleSheetId: "ss-abort" };
          case "DOM.resolveNode": {
            resolveCount += 1;
            const id = Number(params?.backendNodeId ?? 0);
            if (resolveCount === 24) {
              controller.abort(new Error("cancelled mid-measure"));
            }
            return { object: { objectId: `abort-obj-${id}` } };
          }
          case "Runtime.callFunctionOn":
            return {
              result: {
                value: {
                  elementBox: { x: 10, y: 10, width: 40, height: 20 },
                  clippedBox: { x: 10, y: 10, width: 40, height: 20 },
                  clippedByAncestor: false,
                },
              },
            };
          case "Runtime.releaseObject":
            released.add(String(params?.objectId ?? ""));
            return {};
          default:
            return {};
        }
      },
    } as unknown as CDPSession;

    const mockPage = {
      url: () => "http://127.0.0.1/abort",
      async evaluate(fn: (...args: unknown[]) => unknown): Promise<unknown> {
        if (fn.toString().includes("devicePixelRatio")) {
          return { width: 800, height: 600, devicePixelRatio: 1, scrollX: 0, scrollY: 0 };
        }
        return undefined;
      },
      screenshot: async () => makeSyntheticPng(800, 600),
    } as unknown as Page;

    const refs = new Map(
      Array.from({ length: 60 }, (_, idx) => {
        const ref = `e${idx + 1}`;
        return [
          ref,
          {
            ref,
            role: "button",
            name: `B${idx + 1}`,
            backendDOMNodeId: 200 + idx,
            frameUrl: "http://127.0.0.1/abort",
            inShadowDom: false,
            isUniqueId: false,
            isUniqueTestId: false,
            nthIndex: 0,
          },
        ] as const;
      }),
    );

    await expect(
      screenshotWithAccessibilityLabels(mockPage, {
        snapshot: {
          text: "",
          fullText: "",
          refs,
          refCount: refs.size,
          approxTokens: 50,
          frameCount: 1,
          shadowElementCount: 0,
        },
        signal: controller.signal,
        cdpSessions: new WeakMap<Page, CDPSession>([[mockPage, mockCdp]]),
      }),
    ).rejects.toThrow("cancelled mid-measure");

    // Stopped after the first batch of 24 rather than running all 60.
    expect(resolveCount).toBeLessThanOrEqual(24);
    expect(released.size).toBe(resolveCount);
  });
});

describe("AF_UNIX daemon-backed SessionBridge & CLI wiring (issue #85)", () => {
  const validDigest = "a1b2c3d4".repeat(8);
  const sampleTarget = {
    device: "test-device",
    browser: "chrome-beta",
    profile: "profile-key-1",
  } as const;

  test("resolves target via session_ownership and sends exact close_session requests for handoff and releasePage", async () => {
    const server = await startMockDaemonControlServer((req) => {
      if (req.type === "session_ownership") {
        return {
          type: "ownership",
          session: {
            session_id: req.session_id,
            target: sampleTarget,
            label: "orders",
            agent_id: "agent-1",
            task_id: "task-1",
            state: "active",
            owned_tabs: 1,
            executor_connected: true,
            idle_ms: 5,
          },
          owned_tab_ids: [42],
          user_tab_ids: [],
          owner_review: [],
        };
      }
      if (req.type === "close_session") {
        return {
          type: "session_closed",
          session_id: req.session_id,
          closed_tabs: req.keep_tabs === true ? 0 : 1,
          surviving_tabs: 0,
          preserved_tabs: req.keep_tabs === true ? 1 : 0,
        };
      }
      return { type: "refused", code: "invalid_configuration", detail: "unexpected request" };
    });

    try {
      const bridge = createDaemonSessionBridge({
        controlSocketPath: server.socketPath,
        sessionId: "sess-123",
        recoveryDigest: validDigest,
        agentId: "agent-1",
        taskId: "task-1",
      });

      const handoffRes = await bridge.handoff({
        reason: "Need 2FA on https://app.example/?token=secret123",
        timeoutMs: 5_000,
        notifyOwner: true,
      });
      expect(handoffRes.status).toBe("requested");
      expect(handoffRes.reason).toContain("token=[REDACTED]");
      expect(handoffRes.reason).not.toContain("secret123");
      expect(handoffRes.elapsedMs).toBeGreaterThanOrEqual(0);

      // Subsequent releasePage calls reuse the cached target without repeating session_ownership.
      const keepRes = await bridge.releasePage({
        keepTabOpen: true,
        reason: "Hand over for owner review",
      });
      expect(keepRes).toEqual({
        released: true,
        keepTabOpen: true,
        reason: "Hand over for owner review",
      });

      const closeRes = await bridge.releasePage({ keepTabOpen: false });
      expect(closeRes).toEqual({ released: true, keepTabOpen: false });

      expect(server.received).toEqual([
        { type: "session_ownership", session_id: "sess-123" },
        {
          type: "close_session",
          target: sampleTarget,
          session_id: "sess-123",
          recovery_digest: validDigest,
          keep_tabs: true,
        },
        {
          type: "close_session",
          target: sampleTarget,
          session_id: "sess-123",
          recovery_digest: validDigest,
          keep_tabs: true,
        },
        {
          type: "close_session",
          target: sampleTarget,
          session_id: "sess-123",
          recovery_digest: validDigest,
          keep_tabs: false,
        },
      ]);

      // Explicit target option bypasses session_ownership completely.
      server.received.length = 0;
      const directBridge = createDaemonSessionBridge({
        controlSocketPath: server.socketPath,
        sessionId: "sess-direct",
        recoveryDigest: validDigest,
        target: sampleTarget,
      });
      await directBridge.handoff({
        reason: "Manual review",
        timeoutMs: 5_000,
        notifyOwner: true,
      });
      expect(server.received).toEqual([
        {
          type: "close_session",
          target: sampleTarget,
          session_id: "sess-direct",
          recovery_digest: validDigest,
          keep_tabs: true,
        },
      ]);
    } finally {
      await server.close();
    }
  });

  test("handles daemon refusals fail-closed and never leaks recovery_digest or secrets", async () => {
    const server = await startMockDaemonControlServer((req) => {
      if (req.type === "close_session") {
        // Deliberately echo the digest and a bearer token to verify strict client-side redaction.
        return {
          type: "refused",
          code: "unauthorized_caller",
          reason: `digest mismatch ${String(req.recovery_digest)} Bearer topsecret-999`,
        };
      }
      return {
        type: "refused",
        code: "browser_unavailable",
        reason: "session_not_found",
      };
    });

    const symlinkDir = mkdtempSync(join(tmpdir(), "oxi-ctrl-sym-"));
    try {
      const bridge = createDaemonSessionBridge({
        controlSocketPath: server.socketPath,
        sessionId: "sess-refused",
        recoveryDigest: validDigest,
        target: sampleTarget,
      });

      let caughtMessage = "";
      try {
        await bridge.handoff({ reason: "2FA", timeoutMs: 5_000, notifyOwner: true });
      } catch (err) {
        caughtMessage = err instanceof Error ? err.message : String(err);
      }
      expect(caughtMessage).toContain("unauthorized_caller");
      expect(caughtMessage).not.toContain(validDigest);
      expect(caughtMessage).not.toContain("topsecret-999");
      expect(caughtMessage).toContain("[REDACTED_DIGEST]");
      expect(caughtMessage).toContain("Bearer [REDACTED]");

      // Refusal on session_ownership also fails closed.
      const lookupBridge = createDaemonSessionBridge({
        controlSocketPath: server.socketPath,
        sessionId: "sess-missing",
        recoveryDigest: validDigest,
      });
      await expect(lookupBridge.releasePage({ keepTabOpen: true })).rejects.toThrow(
        /browser_unavailable.*session_not_found/,
      );

      // Invalid digest rejected without echoing the bad value.
      expect(() =>
        createDaemonSessionBridge({
          controlSocketPath: server.socketPath,
          sessionId: "sess-bad-digest",
          recoveryDigest: "not-a-valid-digest-secret-value",
        }),
      ).toThrow(/expected 64-character SHA-256 hex digest/);

      // Symlinked control socket rejected at connect time.
      const symSock = join(symlinkDir, "link.sock");
      symlinkSync(server.socketPath, symSock);
      const symBridge = createDaemonSessionBridge({
        controlSocketPath: symSock,
        sessionId: "sess-sym",
        recoveryDigest: validDigest,
        target: sampleTarget,
      });
      await expect(symBridge.releasePage({ keepTabOpen: true })).rejects.toThrow(/symlinked/);
    } finally {
      rmSync(symlinkDir, { recursive: true, force: true });
      await server.close();
    }
  });

  test("runCliMain wires real daemon SessionBridge from flags or env vars, keeps local stub when omitted, and fails closed on partial config", async () => {
    const cdpToken = "b".repeat(32);
    const controlServer = await startMockDaemonControlServer((req) => {
      if (req.type === "session_ownership") {
        return {
          type: "ownership",
          session: {
            session_id: req.session_id,
            target: sampleTarget,
            label: "cli-handoff",
            agent_id: "agent-cli",
            task_id: "task-cli",
            state: "active",
            owned_tabs: 1,
            executor_connected: true,
            idle_ms: 2,
          },
          owned_tab_ids: [77],
          user_tab_ids: [],
          owner_review: [],
        };
      }
      return {
        type: "session_closed",
        session_id: req.session_id,
        closed_tabs: 0,
        surviving_tabs: 0,
        preserved_tabs: 1,
      };
    });

    const cdpServer = await startMockUnixWsServer();
    try {
      // 1. Omitting control-socket config preserves local stub fallback (bridge === undefined).
      let observedBridgeWhenOmitted: SessionBridge | undefined;
      {
        const input = new PassThrough();
        const output = new PassThrough();
        const signals = new EventEmitter();
        input.end(`${JSON.stringify({ shutdown: true })}\n`);
        const exitCode = await runCliMain({
          argv: [
            "--cdp-socket",
            cdpServer.socketPath,
            "--session-token",
            cdpToken,
            "--artifacts-dir",
            join(cdpServer.dir, "artifacts-stub"),
          ],
          env: {},
          stdin: input,
          stdout: output,
          signalTarget: signals,
          connectUnixSocket: async (opts) => {
            observedBridgeWhenOmitted = opts.bridge;
            const transport = new UnixCdpWebSocketTransport({
              socketPath: opts.socketPath,
              requestPath: `/session/${opts.sessionToken}`,
            });
            await transport.connect(5_000);
            return createTransportBackedSession(transport, opts.artifactsDir, opts.bridge);
          },
        });
        expect(exitCode).toBe(0);
        expect(observedBridgeWhenOmitted).toBeUndefined();
      }

      // 2. Partial configuration fails closed rather than silently falling back to a no-op stub.
      await expect(
        runCliMain({
          argv: ["--control-socket", controlServer.socketPath, "--session-id", "sess-partial"],
          env: {},
          stdin: new PassThrough(),
          stdout: new PassThrough(),
          signalTarget: new EventEmitter(),
        }),
      ).rejects.toThrow(/incomplete daemon session bridge configuration/);

      // 3. Full configuration via env vars wires the real daemon bridge into ExecutorSession.
      {
        const cdpServer2 = await startMockUnixWsServer();
        const input = new PassThrough();
        const output = new PassThrough();
        const signals = new EventEmitter();
        const stdoutChunks: string[] = [];
        output.setEncoding("utf8");
        output.on("data", (chunk: string) => stdoutChunks.push(chunk));

        try {
          input.write(
            `${JSON.stringify({
              id: "handoff-cli",
              code: 'return await handoff({ reason: "Complete 2FA", showCard: false });',
            })}\n`,
          );
          input.end(`${JSON.stringify({ shutdown: true })}\n`);

          const exitCode = await runCliMain({
            argv: [
              "--cdp-socket",
              cdpServer2.socketPath,
              "--session-token",
              cdpToken,
              "--artifacts-dir",
              join(cdpServer2.dir, "artifacts-daemon"),
            ],
            env: {
              OXI_BROWSER_USE_CONTROL_SOCKET: controlServer.socketPath,
              OXI_BROWSER_USE_SESSION_ID: "sess-env-wired",
              OXI_BROWSER_USE_RECOVERY_DIGEST: validDigest,
              OXI_BROWSER_USE_AGENT_ID: "agent-cli",
              OXI_BROWSER_USE_TASK_ID: "task-cli",
            },
            stdin: input,
            stdout: output,
            signalTarget: signals,
            connectUnixSocket: async (opts) => {
              expect(opts.bridge).toBeDefined();
              const transport = new UnixCdpWebSocketTransport({
                socketPath: opts.socketPath,
                requestPath: `/session/${opts.sessionToken}`,
              });
              await transport.connect(5_000);
              return createTransportBackedSession(transport, opts.artifactsDir, opts.bridge);
            },
          });

          expect(exitCode).toBe(0);
          const stdoutText = stdoutChunks.join("");
          expect(stdoutText).toContain('"id":"handoff-cli"');
          expect(stdoutText).toContain('"ok":true');
          expect(stdoutText).toContain("requested");
          expect(stdoutText).not.toContain(validDigest);

          expect(controlServer.received).toEqual([
            { type: "session_ownership", session_id: "sess-env-wired" },
            {
              type: "close_session",
              target: sampleTarget,
              session_id: "sess-env-wired",
              recovery_digest: validDigest,
              keep_tabs: true,
            },
          ]);
        } finally {
          await cdpServer2.close();
        }
      }

      // 4. Direct releasePage + handoff helper integration via ExecutorSession with daemon bridge.
      {
        controlServer.received.length = 0;
        const artifactsDir = mkdtempSync(join(tmpdir(), "oxi-bridge-helper-"));
        try {
          const mockPage = {
            isClosed: () => false,
            on: () => {},
            once: () => {},
            url: () => "https://app.example/checkout?token=hidden-tok",
            close: async () => {},
          } as unknown as Page;
          const mockContext = {
            pages: () => [mockPage],
            newPage: async () => mockPage,
            on: () => {},
          } as unknown as BrowserContext;
          const mockBrowser = { close: async () => {} } as unknown as Browser;
          const session = new ExecutorSession({
            browser: mockBrowser,
            context: mockContext,
            page: mockPage,
            artifactsDir,
            bridge: createDaemonSessionBridge({
              controlSocketPath: controlServer.socketPath,
              sessionId: "sess-helper",
              recoveryDigest: validDigest,
              target: sampleTarget,
            }),
          });

          const hRes = await handoff(session, {
            reason: "Owner verification",
            showCard: false,
          });
          expect(hRes.status).toBe("requested");

          const rRes = await releasePage(session, {
            reason: "Done with checkout",
            keepTabOpen: true,
          });
          expect(rRes).toEqual({
            released: true,
            keepTabOpen: true,
            reason: "Done with checkout",
          });

          expect(controlServer.received).toEqual([
            {
              type: "close_session",
              target: sampleTarget,
              session_id: "sess-helper",
              recovery_digest: validDigest,
              keep_tabs: true,
            },
            {
              type: "close_session",
              target: sampleTarget,
              session_id: "sess-helper",
              recovery_digest: validDigest,
              keep_tabs: true,
            },
          ]);
        } finally {
          rmSync(artifactsDir, { recursive: true, force: true });
        }
      }
    } finally {
      await cdpServer.close();
      await controlServer.close();
    }
  });
});
