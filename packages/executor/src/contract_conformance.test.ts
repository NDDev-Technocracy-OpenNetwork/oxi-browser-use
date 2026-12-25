// SPDX-License-Identifier: Apache-2.0

import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import {
  type BrowserChannel,
  DEFAULT_EXECUTION_TIMEOUT_MS,
  DEFAULT_MAX_OUTPUT_CHARS,
  EXECUTOR_PROTOCOL_VERSION,
  type ExecutionRequestMessage,
  type ExecutionResponse,
  type ExecutionShutdownMessage,
  type ExecutorControlMessage,
  type ExecutorReadyMessage,
  MAX_CDP_WS_MESSAGE_BYTES,
  MAX_NDJSON_LINE_BYTES,
  MAX_UNIX_SOCKET_PATH_BYTES,
  PROTOCOL_VERSION,
  PURPOSE_SECRET_MARKERS,
  PURPOSE_SECRET_PREFIXES,
} from "./contract.generated.ts";
import {
  MAX_NDJSON_LINE_BYTES as EXEC_MAX_NDJSON_BYTES,
  EXECUTOR_PROTOCOL_VERSION as EXEC_VERSION,
  ExecutorEngine,
  runNdjsonLoop,
} from "./execution.ts";
import {
  MAX_UNIX_SOCKET_PATH_BYTES as SEC_MAX_SOCKET_BYTES,
  scrubSensitiveText,
  validateUnixSocketPath,
} from "./security.ts";
import {
  MAX_WS_MESSAGE_BYTES,
  type SupportedSandboxChannel,
  toPlaywrightLaunchChannel,
  UnixCdpWebSocketTransport,
  WS_CLOSE_ABNORMAL_SESSION,
} from "./session.ts";

interface GoldenScrubbingCase {
  readonly name: string;
  readonly input_parts: readonly string[];
  readonly must_not_contain: readonly string[];
  readonly executor_must_contain: readonly string[];
}

interface GoldenSuite {
  readonly secret_scrubbing: readonly GoldenScrubbingCase[];
}

describe("executor Rust SSOT contract alignment", () => {
  test("shared transport and executor limits match Rust contract constants", () => {
    expect(PROTOCOL_VERSION).toBe(1);
    expect(EXECUTOR_PROTOCOL_VERSION).toBe(1);
    expect(EXEC_VERSION).toBe(EXECUTOR_PROTOCOL_VERSION);
    expect(MAX_UNIX_SOCKET_PATH_BYTES).toBe(100);
    expect(SEC_MAX_SOCKET_BYTES).toBe(100);
    expect(MAX_CDP_WS_MESSAGE_BYTES).toBe(32 * 1024 * 1024);
    expect(MAX_WS_MESSAGE_BYTES).toBe(32 * 1024 * 1024);
    expect(MAX_NDJSON_LINE_BYTES).toBe(4 * 1024 * 1024);
    expect(EXEC_MAX_NDJSON_BYTES).toBe(4 * 1024 * 1024);
    expect(DEFAULT_MAX_OUTPUT_CHARS).toBe(10_000);
    expect(DEFAULT_EXECUTION_TIMEOUT_MS).toBe(30_000);
    expect(PURPOSE_SECRET_MARKERS).toHaveLength(8);
    expect(PURPOSE_SECRET_PREFIXES).toHaveLength(11);
  });

  test("validateUnixSocketPath enforces the 100-byte sun_path limit", () => {
    const overLimit = `/${"a".repeat(MAX_UNIX_SOCKET_PATH_BYTES)}`; // 101 bytes
    expect(Buffer.byteLength(overLimit, "utf8")).toBe(101);
    expect(() => validateUnixSocketPath(overLimit)).toThrow(/100 bytes/);
  });

  test("BrowserChannel and SupportedSandboxChannel map contract edge to Playwright msedge", () => {
    const contractEdge: BrowserChannel = "edge";
    const sandboxChannels: readonly SupportedSandboxChannel[] = [
      "chrome-beta",
      "chrome",
      "chrome-dev",
      "chrome-canary",
      "chromium",
      contractEdge,
      "msedge",
    ];
    expect(sandboxChannels.map(toPlaywrightLaunchChannel)).toEqual([
      "chrome-beta",
      "chrome",
      "chrome-dev",
      "chrome-canary",
      "chromium",
      "msedge",
      "msedge",
    ]);
  });

  test("UnixCdpWebSocketTransport rejects frames exceeding the 32 MiB contract limit", async () => {
    const dir = mkdtempSync(join(tmpdir(), "oxi-ws-limit-"));
    const sockPath = join(dir, "cdp.sock");
    let closeReason: string | undefined;
    const closed = new Promise<void>((resolve) => {
      const server = createServer((socket: Socket) => {
        let upgraded = false;
        let buf: Buffer = Buffer.alloc(0);
        socket.on("data", (chunk: Buffer) => {
          buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
          if (upgraded) {
            return;
          }
          const end = buf.indexOf("\r\n\r\n");
          if (end === -1) {
            return;
          }
          const headers = buf.subarray(0, end).toString("utf8");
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
          // Advertise a 32 MiB + 1 byte WebSocket text frame header (no need to send payload).
          const oversizedHeader = Buffer.alloc(10);
          oversizedHeader[0] = 0x81;
          oversizedHeader[1] = 127;
          oversizedHeader.writeBigUInt64BE(BigInt(MAX_CDP_WS_MESSAGE_BYTES + 1), 2);
          socket.write(oversizedHeader);
        });
      });

      server.listen(sockPath, async () => {
        const transport = new UnixCdpWebSocketTransport({
          socketPath: sockPath,
          requestPath: `/session/${"b".repeat(32)}`,
        });
        Object.assign(transport, {
          onclose: (reason?: string) => {
            closeReason = reason;
            server.close(() => resolve());
          },
        });
        try {
          await transport.connect(5_000);
        } catch {
          server.close(() => resolve());
        }
      });
    });

    try {
      await closed;
      expect(closeReason).toContain("exceeds size limit");
      expect(WS_CLOSE_ABNORMAL_SESSION).toBe(4000);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("NDJSON control loop adheres to generated contract wire types", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const lines: string[] = [];
    output.setEncoding("utf8");
    output.on("data", (chunk: string) => {
      for (const line of chunk.split("\n")) {
        if (line.trim().length > 0) {
          lines.push(line);
        }
      }
    });

    const engine = new ExecutorEngine({ session: null });
    const loop = runNdjsonLoop(input, output, engine);

    const execMsg: ExecutionRequestMessage = {
      id: "contract-1",
      code: "return { approxTokens: 10, ok: true };",
      timeout_ms: 5_000,
    };
    const shutdownMsg: ExecutionShutdownMessage = { shutdown: true };
    const messages: readonly ExecutorControlMessage[] = [execMsg, shutdownMsg];
    for (const msg of messages) {
      input.write(`${JSON.stringify(msg)}\n`);
    }
    input.end();
    await loop;

    expect(lines.length).toBeGreaterThanOrEqual(2);
    const ready = JSON.parse(lines[0] ?? "{}") as ExecutorReadyMessage;
    expect(ready).toEqual({ ready: true, protocol_version: EXECUTOR_PROTOCOL_VERSION });

    const response = JSON.parse(lines[1] ?? "{}") as ExecutionResponse;
    expect(response.id).toBe("contract-1");
    expect(response.ok).toBe(true);
    expect(response.output).toContain('"approxTokens": 10');
    expect(response.output).toContain('"ok": true');
  });
});

describe("shared golden secret scrubbing conformance", () => {
  const goldenUrl = new URL("../../../tests/golden/policy-conformance.json", import.meta.url);
  const suite = JSON.parse(readFileSync(goldenUrl, "utf8")) as GoldenSuite;

  test("scrubSensitiveText satisfies every golden secret scrubbing vector", () => {
    for (const entry of suite.secret_scrubbing) {
      const input = entry.input_parts.join("");
      const scrubbed = scrubSensitiveText(input);
      for (const forbidden of entry.must_not_contain) {
        expect(scrubbed).not.toContain(forbidden);
      }
      for (const required of entry.executor_must_contain) {
        expect(scrubbed).toContain(required);
      }
    }
  });
});
