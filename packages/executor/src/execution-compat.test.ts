// SPDX-License-Identifier: Apache-2.0

import { expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { serializeValueForOutput } from "./execution.ts";
import { ExecutorEngine, ExecutorSession, getLatestLogs } from "./index.ts";

test("snippet log snapshots support array operations immediately and refresh only on await", async () => {
  const artifactsDir = mkdtempSync(join(tmpdir(), "oxi-log-snapshot-"));
  try {
    const page = Object.assign(new EventEmitter(), {
      isClosed: () => false,
      url: () => "about:blank",
      waitForLoadState: async () => {},
      evaluate: async () => "complete",
    });
    const session = new ExecutorSession({
      artifactsDir,
      browser: {} as Browser,
      context: { pages: () => [page], on: () => {} } as unknown as BrowserContext,
      page: page as unknown as Page,
    });
    const engine = new ExecutorEngine({ session });
    const flushes: number[] = [];
    session.logs.flushPendingBodies = async (timeoutMs) => {
      flushes.push(timeoutMs ?? 0);
      await Promise.resolve();
      session.logs.push({
        timestampMs: 2,
        pageUrl: "about:blank",
        source: "network",
        level: "error",
        text: "HTTP 503 | body: retry later",
        responseBody: "retry later",
      });
    };
    session.logs.push({
      timestampMs: 1,
      pageUrl: "about:blank",
      source: "console",
      level: "info",
      text: "ready",
    });
    expect("then" in getLatestLogs(session)).toBe(false);
    const sync = await engine.execute({
      id: "sync",
      code: `
        const logs = getLatestLogs();
        return [Array.isArray(logs), Object.keys(logs), logs.map(log => log.text), logs];
      `,
    });
    expect(sync.ok).toBe(true);
    expect(JSON.parse(sync.output)).toEqual([true, ["0"], ["ready"], getLatestLogs(session)]);
    expect(flushes).toEqual([]);

    const unrelated = await engine.execute({ id: "unrelated", code: "return 42;" });
    expect(unrelated.output).toBe("42");
    expect(flushes).toEqual([]);

    const refreshed = await engine.execute({
      id: "await",
      code: `
        const logs = getLatestLogs({ search: "retry", level: "error" });
        const [first, second] = await Promise.all([logs, logs]);
        return [logs.length, first.map(log => log.responseBody), first === second, "then" in first];
      `,
    });
    expect(refreshed.ok).toBe(true);
    expect(JSON.parse(refreshed.output)).toEqual([0, ["retry later"], true, false]);
    expect(flushes).toEqual([250]);
    expect(refreshed.steps.map((step) => step.name)).toEqual(["getLatestLogs"]);

    session.logs.clear();
    const load = await engine.execute({
      id: "load",
      code: `
        await waitForPageLoad({ networkIdleMs: 1 });
        return getLatestLogs().map(log => log.responseBody);
      `,
    });
    expect(JSON.parse(load.output)).toEqual(["retry later"]);
    expect(flushes).toEqual([250, 250]);

    session.logs.flushPendingBodies = async () => {
      throw new Error("body read failed");
    };
    const failed = await engine.execute({ id: "failed", code: "return await getLatestLogs();" });
    expect(failed.ok).toBe(false);
    expect(failed.error?.message).toBe("body read failed");
    expect(failed.steps[0]?.status).toBe("error");
    const handled = await engine.execute({
      id: "handled",
      code: `
        const logs = getLatestLogs();
        const error = await logs.catch(e => e.message).finally(() => { state.settled = true; });
        return [error, state.settled];
      `,
    });
    expect(JSON.parse(handled.output)).toEqual(["body read failed", true]);
  } finally {
    rmSync(artifactsDir, { recursive: true, force: true });
  }
});

test("non-byte views retain native JSON output", () => {
  const views = [
    new Uint16Array([256]),
    new Int32Array([-1]),
    new Float64Array([1.25]),
    new DataView(new ArrayBuffer(4)),
  ];
  expect(serializeValueForOutput(views)).toBe(JSON.stringify(views, null, 2));
  for (const view of views) {
    expect(serializeValueForOutput(view)).toBe(JSON.stringify(view, null, 2));
  }
});

test("array indices are read once, including non-enumerable getters on frozen arrays", () => {
  let reads = 0;
  const values = [Buffer.alloc(1), undefined, null];
  Object.defineProperty(values, "1", {
    enumerable: false,
    get: () => (++reads === 1 ? Buffer.alloc(2) : new Set(["replacement"])),
  });
  const output = serializeValueForOutput(Object.freeze(values));
  expect(reads).toBe(1);
  expect(JSON.parse(output)).toEqual(["[Buffer 1 bytes]", "[Buffer 2 bytes]", null]);
});

test("inspection fallback for cycles does not invoke accessors a second time", () => {
  let reads = 0;
  const cycle = {
    get field() {
      return ++reads;
    },
    get self() {
      return this;
    },
  };
  expect(serializeValueForOutput(cycle)).toContain("field");
  expect(reads).toBe(1);
});

test("output uses the first accessor value and compacts binary and collection results", () => {
  let reads = 0;
  const value = Object.freeze({
    get payload() {
      return ++reads === 1 ? "original" : new Map([["wrong", true]]);
    },
    get bytes() {
      return Buffer.alloc(32_768);
    },
    get nested() {
      return new Map([["tags", new Set([new Uint8Array(3), "ready"])]]);
    },
    plain: { type: "Buffer", data: [1, 2] },
    ["__proto__"]: { safe: true },
    custom: {
      toJSON(key: string) {
        return { key, value: Buffer.alloc(7) };
      },
    },
  });
  const output = serializeValueForOutput(value);
  expect(reads).toBe(1);
  expect(JSON.parse(output)).toEqual({
    payload: "original",
    bytes: "[Buffer 32768 bytes]",
    nested: { tags: ["[Buffer 3 bytes]", "ready"] },
    plain: { type: "Buffer", data: [1, 2] },
    ["__proto__"]: { safe: true },
    custom: { key: "custom", value: "[Buffer 7 bytes]" },
  });
});

test("getter output preserves JSON order, redaction and console budgets", async () => {
  const engine = new ExecutorEngine({ maxOutputChars: 256 });
  const result = await engine.execute({
    id: "accessors",
    code: `
      state.reads = 0;
      console.log("diagnostic");
      return {
        get first() {
          state.reads++;
          return { toJSON() { state.ready = true; return "Bearer fixture"; } };
        },
        get second() { return state.ready ? "ordered" : "early"; },
        long: "x".repeat(500)
      };
    `,
  });
  expect(result.ok).toBe(true);
  expect(engine.state.reads).toBe(1);
  expect(result.output).toContain("Bearer [REDACTED]");
  expect(result.output).not.toContain("fixture");
  expect(result.output).toContain("ordered");
  expect(result.output).toContain("[console]\ndiagnostic");
  expect(result.truncated).toBe(true);
  expect(result.output.length).toBeLessThanOrEqual(256);
});
