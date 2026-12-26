// SPDX-License-Identifier: Apache-2.0

import { expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import type { Page } from "playwright-core";
import { PageLogCollector } from "./session.ts";

const json = { "Content-Type": "application/json" };
const small = { ...json, "Content-Length": "8" };

function fixture() {
  const logs = new PageLogCollector();
  const page = Object.assign(new EventEmitter(), { url: () => "https://example.test/" });
  logs.attachPage(page as unknown as Page);
  function respond(
    headers: Record<string, string>,
    text: () => Promise<string>,
    metadata?: {
      finished: () => Promise<Error | null>;
      sizes: () => Promise<{ responseBodySize: number }>;
    },
  ) {
    page.emit("response", {
      status: () => 503,
      url: () => "https://example.test/api?api_key=fixture-value",
      request: () => ({ method: () => "POST", sizes: metadata?.sizes }),
      headers: () => headers,
      finished: metadata?.finished,
      text,
    });
  }
  return { logs, respond };
}

test("16 delayed oversized JSON errors keep status logs and start zero reads", async () => {
  const { logs, respond } = fixture();
  const delayed = Promise.withResolvers<string>();
  let reads = 0;
  for (let i = 0; i < 16; i++) {
    respond({ ...json, "Content-Length": "10485760" }, () => {
      reads++;
      return delayed.promise;
    });
  }
  respond(small, async () => "retrying");
  delayed.resolve("unused");
  await logs.flushPendingBodies();
  expect(reads).toBe(0);
  expect(logs.all()).toHaveLength(17);
  for (const entry of logs.all().slice(0, 16)) {
    expect(entry.text).toBe("POST https://example.test/api?api_key=[REDACTED] -> HTTP 503");
    expect(entry.responseBody).toBeUndefined();
  }
  expect(logs.all().at(-1)?.responseBody).toBe("retrying");
});

test("unknown, malformed, ambiguous, oversized and encoded lengths fail closed", async () => {
  const { logs, respond } = fixture();
  let reads = 0;
  for (const headers of [
    json,
    {},
    ...["", "-1", "0", "2.5", "8junk", "8, 8", "65537"].map((length) => ({
      ...json,
      "content-length": length,
    })),
    { "content-length": "16385" },
    { ...small, "Content-Encoding": "gzip" },
    { ...small, "Transfer-Encoding": "chunked" },
    { ...small, "Content-Type": "image/png" },
  ]) {
    respond(headers, async () => {
      reads++;
      return "unexpected";
    });
    await logs.flushPendingBodies();
  }
  expect(reads).toBe(0);
});

test("small untyped text is supported but binary and over-limit content stay out", async () => {
  const { logs, respond } = fixture();
  respond({ "content-length": "8" }, async () => "retrying");
  respond({ "content-length": "3" }, async () => "a\0b");
  respond({ "content-length": "8" }, async () => "x".repeat(16_385));
  await logs.flushPendingBodies();
  expect(logs.all().map((entry) => entry.responseBody)).toEqual(["retrying", undefined, undefined]);
});

test("only a finished, small unencoded response can supply a missing length", async () => {
  const { logs, respond } = fixture();
  const calls: string[] = [];
  const body = '{"detail":"retry","password":"fixture-value","auth":"Bearer fixture-token"}';
  const text = async () => {
    calls.push("text");
    return body;
  };
  const metadata = {
    finished: async () => {
      calls.push("finished");
      return null;
    },
    sizes: async () => {
      calls.push("sizes");
      return { responseBodySize: body.length };
    },
  };
  respond({ ...json, "transfer-encoding": "chunked" }, text, metadata);
  await logs.flushPendingBodies();
  expect(calls).toEqual(["finished", "sizes", "text"]);
  const entry = logs.all()[0];
  expect(entry?.responseBody).toContain('"detail":"retry"');
  expect(entry?.responseBody).toContain("Bearer [REDACTED]");
  expect(JSON.stringify(entry)).not.toContain("fixture-");

  calls.length = 0;
  respond({ ...json, "content-encoding": "br" }, text, metadata);
  respond({ ...json, "content-length": "bad" }, text, metadata);
  respond(json, text, { ...metadata, finished: async () => new Error("aborted") });
  await logs.flushPendingBodies();
  expect(calls).toEqual([]);
  for (const responseBodySize of [0, -1, 1.5, Number.NaN, 65_537]) {
    respond(json, text, { ...metadata, sizes: async () => ({ responseBodySize }) });
    await logs.flushPendingBodies();
  }
  expect(calls).not.toContain("text");
});

test("stalled reads expire once but occupy slots until the underlying calls settle", async () => {
  const { logs, respond } = fixture();
  const stalled = Promise.withResolvers<string>();
  let reads = 0;
  const read = () => {
    reads++;
    return stalled.promise;
  };
  for (let i = 0; i < 16; i++) respond(small, read);
  expect(reads).toBe(4);
  await logs.flushPendingBodies(0);
  respond(small, read);
  expect(reads).toBe(4);
  const stale = logs.all().slice();
  stalled.resolve("too late");
  await stalled.promise;
  expect(stale.every((entry) => entry.responseBody === undefined)).toBe(true);
  respond(small, async () => "retrying");
  await logs.flushPendingBodies();
  expect(logs.all().at(-1)?.responseBody).toBe("retrying");
});

test("clearing the ring drops pending work without freeing live slots", async () => {
  const { logs, respond } = fixture();
  const stalled = Promise.withResolvers<string>();
  for (let i = 0; i < 4; i++) respond(small, () => stalled.promise);
  const stale = logs.all().slice();
  logs.clear();
  let read = false;
  respond(small, async () => {
    read = true;
    return "retrying";
  });
  stalled.resolve("too late");
  await stalled.promise;
  expect(read).toBe(false);
  expect(stale.every((entry) => entry.responseBody === undefined)).toBe(true);
  expect(logs.all()).toHaveLength(1);
});

test("one caller timing out does not discard another caller's pending diagnostics", async () => {
  const { logs, respond } = fixture();
  const delayed = Promise.withResolvers<string>();
  respond(small, () => delayed.promise);
  const normal = logs.flushPendingBodies();
  await logs.flushPendingBodies(5);
  expect(logs.all()[0]?.responseBody).toBeUndefined();
  delayed.resolve("retrying");
  await normal;
  expect(logs.all()[0]?.responseBody).toBe("retrying");
});

test("late completion and size probes cannot start a stale text read", async () => {
  const { logs, respond } = fixture();
  const finished = Promise.withResolvers<null>();
  const sizes = Promise.withResolvers<{ responseBodySize: number }>();
  let probes = 0;
  let reads = 0;
  const metadata = {
    finished: () => finished.promise,
    sizes: () => {
      probes++;
      return sizes.promise;
    },
  };
  const text = async () => {
    reads++;
    return "too late";
  };
  respond(json, text, metadata);
  respond(json, text, { ...metadata, finished: async () => null });
  await logs.flushPendingBodies();
  finished.resolve(null);
  sizes.resolve({ responseBodySize: 8 });
  await Promise.all([finished.promise, sizes.promise]);
  expect(probes).toBe(1);
  expect(reads).toBe(0);
});
