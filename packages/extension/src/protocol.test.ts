import { describe, expect, test } from "bun:test";
import { PartAssembler, parseHostMessage } from "./protocol.ts";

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
});
