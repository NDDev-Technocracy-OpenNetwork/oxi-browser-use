import { describe, expect, test } from "bun:test";
import { decodeBase64, decodeBase64Atob, PartAssembler, parseHostMessage } from "./protocol.ts";

const PART_BYTES = 500 * 1024;

function split(id: string, message: unknown, size = PART_BYTES): Record<string, unknown>[] {
  const bytes = Buffer.from(JSON.stringify(message));
  const total = Math.ceil(bytes.length / size);
  return Array.from({ length: total }, (_, index) => ({
    type: "part",
    id,
    index,
    total,
    data: bytes.subarray(index * size, (index + 1) * size).toString("base64"),
  }));
}

describe("PartAssembler", () => {
  test("reassembles a large message, even when a slice cuts a character in half", () => {
    const message = { type: "ping", text: "қ".repeat(PART_BYTES) };
    const parts = split("a", message, PART_BYTES - 1);
    expect(parts.length).toBeGreaterThan(2);
    const assembler = new PartAssembler();
    const results = parts.map((part) => assembler.accept(part));
    expect(results.slice(0, -1).every((result) => result === undefined)).toBe(true);
    expect(results.at(-1)).toEqual(message);
  });

  test("keeps interleaved and unordered messages apart", () => {
    const [a0, a1] = split("a", { n: 1 }, 4);
    const [b0, b1] = split("b", { n: 2 }, 4);
    const assembler = new PartAssembler();
    for (const part of [a1, b0]) {
      expect(assembler.accept(part ?? {})).toBeUndefined();
    }
    expect(assembler.accept(a0 ?? {})).toEqual({ n: 1 });
    expect(assembler.accept(b1 ?? {})).toEqual({ n: 2 });
  });

  test("rejects malformed, repeated, and excessive slices", () => {
    const part = { type: "part", id: "a", index: 0, total: 2, data: "e30=" };
    for (const change of [{ index: 2 }, { total: 0 }, { total: 129 }, { data: "%" }, { id: 1 }]) {
      expect(() => new PartAssembler().accept({ ...part, ...change })).toThrow("invalid");
    }
    const assembler = new PartAssembler();
    assembler.accept(part);
    expect(() => assembler.accept(part)).toThrow("sequence");
    for (const id of ["b", "c", "d", "e"]) {
      assembler.accept({ ...part, id });
    }
    expect(() => assembler.accept({ ...part, id: "f" })).toThrow("open messages");
  });

  test("forgets messages that stay incomplete", () => {
    let now = 0;
    const assembler = new PartAssembler(() => now);
    const [first, second] = split("a", { n: 1 }, 4);
    assembler.accept(first ?? {});
    now = 31_000;
    expect(assembler.accept(second ?? {})).toBeUndefined();
  });

  test("fast path and atob fallback agree on RFC 4648 vectors, multi-chunk UTF-8, and strict rejections", () => {
    const vectors: readonly [string, string][] = [
      ["", ""],
      ["f", "Zg=="],
      ["fo", "Zm8="],
      ["foo", "Zm9v"],
      ["foob", "Zm9vYg=="],
      ["fooba", "Zm9vYmE="],
      ["foobar", "Zm9vYmFy"],
      ["Привет 🚀 中文", Buffer.from("Привет 🚀 中文", "utf8").toString("base64")],
    ];
    const decoder = new TextDecoder("utf-8", { fatal: true });
    for (const [plain, encoded] of vectors) {
      const fastBytes = decodeBase64(encoded);
      const fallbackBytes = decodeBase64Atob(encoded);
      expect(fastBytes).toEqual(fallbackBytes);
      expect(decoder.decode(fastBytes)).toBe(plain);
    }

    // Strict rejections: malformed chars, trailing garbage, missing padding, and non-zero pad bits.
    const invalidInputs = [
      "%",
      "a",
      "====",
      "e30=!",
      "e30=ab",
      "YQ", // unpadded 1-byte chunk
      "YWI", // unpadded 2-byte chunk
      "YR==", // non-zero trailing bits in 1-byte chunk
      "YWJ=", // non-zero trailing bits in 2-byte chunk
      "Zm9v=", // spurious padding on 3-byte chunk
    ];
    for (const bad of invalidInputs) {
      expect(() => decodeBase64(bad)).toThrow();
      expect(() => decodeBase64Atob(bad)).toThrow();
      expect(() =>
        new PartAssembler().accept({ type: "part", id: "fast", index: 0, total: 1, data: bad }),
      ).toThrow("base64 data");
      expect(() =>
        new PartAssembler(Date.now, decodeBase64Atob).accept({
          type: "part",
          id: "fallback",
          index: 0,
          total: 1,
          data: bad,
        }),
      ).toThrow("base64 data");
    }

    // Multi-chunk UTF-8 boundary reassembly through the explicit atob fallback path.
    const message = { type: "ping", text: "қ🚀中".repeat(4_000) };
    const parts = split("utf8-fallback", message, 1_021);
    expect(parts.length).toBeGreaterThan(3);
    const fallbackAssembler = new PartAssembler(Date.now, decodeBase64Atob);
    const fallbackResults = parts.map((part) => fallbackAssembler.accept(part));
    expect(fallbackResults.slice(0, -1).every((result) => result === undefined)).toBe(true);
    expect(fallbackResults.at(-1)).toEqual(message);
  });
});

describe("parseHostMessage", () => {
  test("ignores unknown types and rejects malformed known ones", () => {
    expect(parseHostMessage({ type: "frame_rejected", bytes: 1 })).toBeUndefined();
    expect(() => parseHostMessage({ type: "ping" })).toThrow("ts_ms");
    expect(() => parseHostMessage("ping")).toThrow("envelope");
    const open = { type: "session_open", session_id: "s", generation: "g", reclaim_digest: "d" };
    expect(() => parseHostMessage({ ...open, ownership_mode: "everything" })).toThrow(
      "ownership_mode",
    );
  });

  test("reads the optional reason of a session close", () => {
    const close = { type: "session_close", session_id: "s", generation: "g", reclaim_digest: "d" };
    const proof = { sessionId: "s", generation: "g", reclaimDigest: "d" };
    for (const reason of ["normal", "cancel", "crash", "idle", "revoke"] as const) {
      expect(parseHostMessage({ ...close, reason, keep_tabs: true })).toEqual({
        type: "session_close",
        proof,
        reason,
        keepTabs: true,
      });
    }
    // Neither a missing nor an unknown reason may prevent the cleanup.
    for (const message of [close, { ...close, reason: "future" }, { ...close, reason: 7 }]) {
      const expected = {
        type: "session_close" as const,
        proof,
        reason: undefined,
        keepTabs: false,
      };
      expect(parseHostMessage(message)).toEqual(expected);
    }
  });

  test("reads the optional fields of a CDP command", () => {
    const base = { type: "cdp_command", id: 1, session_id: "s", method: "Page.enable" };
    const parsed = parseHostMessage({ ...base, tab_id: 5, cdp_session_id: "c", params: { a: 1 } });
    expect(parsed).toEqual({
      type: "cdp_command",
      command: {
        id: 1,
        sessionId: "s",
        tabId: 5,
        cdpSessionId: "c",
        method: "Page.enable",
        params: { a: 1 },
      },
    });
    expect(parseHostMessage({ ...base, tab_id: null })).toMatchObject({
      command: { tabId: null, params: {} },
    });
  });

  test("parses owner-tab attach, detach, and audit query host messages", () => {
    const attach = parseHostMessage({
      type: "owner_tab_attach",
      lease_id: "lease-1",
      session_id: "s1",
      generation: "g",
      reclaim_digest: "d",
      task_id: "t1",
      agent_id: "a1",
      allowed_origin: "https://app.example",
      url_prefix: "/orders",
      tab_id: 7,
      purpose: "Inspect order",
      lease_ttl_secs: 300,
    });
    expect(attach).toEqual({
      type: "owner_tab_attach",
      request: {
        leaseId: "lease-1",
        proof: { sessionId: "s1", generation: "g", reclaimDigest: "d" },
        taskId: "t1",
        agentId: "a1",
        allowedOrigin: "https://app.example",
        urlPrefix: "/orders",
        tabId: 7,
        purpose: "Inspect order",
        leaseTtlSecs: 300,
      },
    });
    expect(() =>
      parseHostMessage({
        type: "owner_tab_attach",
        lease_id: "lease-1",
        session_id: "s1",
        generation: "g",
        reclaim_digest: "d",
        task_id: "t1",
        agent_id: "a1",
        allowed_origin: "https://app.example",
        tab_id: 0,
        purpose: "Inspect",
        lease_ttl_secs: 60,
      }),
    ).toThrow("tab_id");

    expect(
      parseHostMessage({
        type: "owner_tab_detach",
        lease_id: "lease-1",
        session_id: "s1",
        generation: "g",
        reclaim_digest: "d",
        reason: "normal",
      }),
    ).toEqual({
      type: "owner_tab_detach",
      request: {
        leaseId: "lease-1",
        proof: { sessionId: "s1", generation: "g", reclaimDigest: "d" },
        reason: "normal",
      },
    });

    expect(
      parseHostMessage({
        type: "owner_tab_audit_query",
        request_id: "req-1",
        limit: 10,
      }),
    ).toEqual({
      type: "owner_tab_audit_query",
      requestId: "req-1",
      limit: 10,
    });
  });

  test("distinguishes omitted vs empty vs populated reconcile_orphan_sessions on hello_ack", () => {
    const base = {
      type: "hello_ack",
      protocol_version: 1,
      enabled: true,
      telemetry_mode: "standard",
      protected_domains: ["bank.example"],
    };
    const legacy = parseHostMessage(base);
    expect(legacy).toEqual({
      type: "hello_ack",
      protocolVersion: 1,
      policy: { enabled: true, telemetryMode: "standard", protectedDomains: ["bank.example"] },
      reconcileOrphanSessions: undefined,
    });

    const empty = parseHostMessage({ ...base, reconcile_orphan_sessions: [] });
    expect(empty).toMatchObject({
      type: "hello_ack",
      reconcileOrphanSessions: [],
    });

    const listed = parseHostMessage({ ...base, reconcile_orphan_sessions: ["s1", "s2"] });
    expect(listed).toMatchObject({
      type: "hello_ack",
      reconcileOrphanSessions: ["s1", "s2"],
    });

    for (const invalid of ["s1", 42, {}, ["s1", 99]]) {
      expect(() => parseHostMessage({ ...base, reconcile_orphan_sessions: invalid })).toThrow(
        "reconcile_orphan_sessions",
      );
    }
  });
});
