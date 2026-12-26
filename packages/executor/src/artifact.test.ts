// SPDX-License-Identifier: Apache-2.0

import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CDPSession, Page } from "playwright-core";
import { captureCleanScreenshot, writeFileNoFollow } from "./visual.ts";

describe("screenshot artifact persistence", () => {
  let root: string;
  let target: string;
  let other: string;
  const bytes = Buffer.from("new");

  beforeEach(() => {
    root = fs.mkdtempSync(join(tmpdir(), "oxi-artifact-"));
    target = join(root, "shot.png");
    other = join(root, "other.png");
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  test("creates a private file and truncates it on an empty overwrite", () => {
    writeFileNoFollow(target, bytes);
    expect(fs.readFileSync(target)).toEqual(bytes);
    if (process.platform !== "win32") {
      expect(fs.lstatSync(target).mode & 0o7777).toBe(0o600);
    }
    writeFileNoFollow(target, new Uint8Array());
    expect(fs.lstatSync(target).size).toBe(0);
  });

  test.skipIf(process.platform === "win32")("tightens only the exact existing file", () => {
    fs.writeFileSync(other, "unrelated", { mode: 0o644 });
    const otherMode = fs.lstatSync(other).mode;
    for (const mode of [0o644, 0o755]) {
      const fd = fs.openSync(target, "w");
      try {
        fs.writeFileSync(fd, "longer previous capture");
        fs.fchmodSync(fd, mode);
      } finally {
        fs.closeSync(fd);
      }
      const original = fs.lstatSync(target);
      expect(original.mode & 0o7777).toBe(mode);
      writeFileNoFollow(target, bytes);
      expect(fs.lstatSync(target).mode & 0o7777).toBe(0o600);
      expect(fs.lstatSync(target).ino).toBe(original.ino);
      expect(fs.readFileSync(target)).toEqual(bytes);
    }
    expect(fs.lstatSync(other).mode).toBe(otherMode);
    expect(fs.readFileSync(other, "utf8")).toBe("unrelated");
  });

  test("rejects a hard link without truncating or changing permissions", () => {
    fs.writeFileSync(other, "original", { mode: 0o644 });
    fs.linkSync(other, target);
    const mode = fs.lstatSync(other).mode;
    expect(() => writeFileNoFollow(target, bytes)).toThrow();
    expect(fs.lstatSync(other).mode).toBe(mode);
    expect(fs.readFileSync(other, "utf8")).toBe("original");
    expect(fs.lstatSync(target).nlink).toBe(2);
  });

  test.skipIf(process.platform === "win32")("fails before truncation if chmod fails", () => {
    fs.writeFileSync(target, "original", { mode: 0o644 });
    const mode = fs.lstatSync(target).mode;
    const chmod = spyOn(fs, "fchmodSync").mockImplementation(() => {
      throw new Error("simulated chmod failure");
    });
    try {
      expect(() => writeFileNoFollow(target, bytes)).toThrow("simulated chmod failure");
    } finally {
      chmod.mockRestore();
    }
    expect(fs.lstatSync(target).mode).toBe(mode);
    expect(fs.readFileSync(target, "utf8")).toBe("original");
  });

  test.skipIf(process.platform === "win32")("rejects a different effective owner", () => {
    fs.writeFileSync(target, "original", { mode: 0o644 });
    const original = fs.lstatSync(target);
    const uid = spyOn(process, "geteuid").mockReturnValue(original.uid + 1);
    try {
      expect(() => writeFileNoFollow(target, bytes)).toThrow();
    } finally {
      uid.mockRestore();
    }
    expect(fs.lstatSync(target).mode).toBe(original.mode);
    expect(fs.readFileSync(target, "utf8")).toBe("original");
  });

  test("rejects directories without changing permissions", () => {
    fs.mkdirSync(target);
    const mode = fs.lstatSync(target).mode;
    expect(() => writeFileNoFollow(target, bytes)).toThrow();
    expect(fs.lstatSync(target).mode).toBe(mode);
  });

  test.skipIf(process.platform === "win32")("rejects dangling and existing leaf links", () => {
    fs.symlinkSync(other, target);
    expect(() => writeFileNoFollow(target, bytes)).toThrow();
    expect(fs.existsSync(other)).toBe(false);
    fs.writeFileSync(other, "original", { mode: 0o644 });
    const mode = fs.lstatSync(other).mode;
    expect(() => writeFileNoFollow(target, bytes)).toThrow();
    expect(fs.lstatSync(other).mode).toBe(mode);
    expect(fs.readFileSync(other, "utf8")).toBe("original");
  });

  test.skipIf(process.platform === "win32")(
    "capture writes directly and rejects linked paths",
    async () => {
      const png = Buffer.from("89504e470d0a1a0a0000000d494844520000000100000001", "hex");
      const page = {
        evaluate: async () => ({
          width: 1,
          height: 1,
          devicePixelRatio: 1,
          scrollX: 0,
          scrollY: 0,
        }),
        screenshot: async () => png,
      } as unknown as Page;
      const cdp = {
        send: async () => ({ frameTree: { frame: { id: "main" } }, styleSheetId: "style" }),
      } as unknown as CDPSession;
      const cdpSessions = new WeakMap([[page, cdp]]);
      fs.symlinkSync(other, target);
      const capture = () =>
        captureCleanScreenshot(page, { artifactsDir: root, outputPath: target, cdpSessions });
      await expect(capture()).rejects.toThrow();
      expect(fs.existsSync(other)).toBe(false);
      fs.writeFileSync(other, "original", { mode: 0o644 });
      const mode = fs.lstatSync(other).mode;
      await expect(capture()).rejects.toThrow();
      expect(fs.lstatSync(other).mode).toBe(mode);
      expect(fs.readFileSync(other, "utf8")).toBe("original");

      const folder = join(root, "folder");
      fs.mkdirSync(folder);
      const alias = join(root, "alias");
      fs.symlinkSync(folder, alias);
      const original = join(folder, "original.png");
      fs.writeFileSync(original, "unchanged");
      await expect(
        captureCleanScreenshot(page, {
          artifactsDir: root,
          outputPath: join(alias, "original.png"),
          cdpSessions,
        }),
      ).rejects.toThrow();
      expect(fs.readFileSync(original, "utf8")).toBe("unchanged");

      const direct = join(folder, "nested", "capture.png");
      const save = () =>
        captureCleanScreenshot(page, { artifactsDir: root, outputPath: direct, cdpSessions });
      await save();
      expect(fs.lstatSync(direct).mode & 0o7777).toBe(0o600);
      fs.chmodSync(direct, 0o644);
      await save();
      expect(fs.lstatSync(direct).mode & 0o7777).toBe(0o600);
      expect(fs.readFileSync(direct)).toEqual(png);
    },
  );
});
