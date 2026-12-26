// SPDX-License-Identifier: Apache-2.0

import { expect, test } from "bun:test";
import { runInNewContext } from "node:vm";
import type { Page } from "playwright-core";
import {
  getCleanHTML,
  getPageMarkdown,
  renderSemanticTreeToMarkdown,
  type SemanticDomNode,
  type SemanticElementNode,
} from "./content.ts";

function element(tag: string, ...children: (SemanticDomNode | string)[]): SemanticElementNode {
  return {
    kind: "element",
    tag,
    attrs: tag === "dialog" ? { open: "" } : {},
    children: children.map((node) =>
      typeof node === "string" ? { kind: "text", text: node } : node,
    ),
  };
}

test("an ancestor portal surrounds the primary content once alongside child and sibling dialogs", () => {
  const main = element(
    "main",
    element("h1", "Long enough primary heading"),
    element("dialog", "Child"),
  );
  const inner = { ...element("div", main, element("p", "After")), attrs: { role: "alertdialog" } };
  const tree = element(
    "body",
    "Noise",
    element("dialog", element("p", "Before"), inner),
    element("dialog", "Sibling"),
  );
  const result = renderSemanticTreeToMarkdown(tree);
  expect(result.markdown).toBe(
    "Before\n\n# Long enough primary heading\n\nChild\n\nAfter\n\nSibling",
  );
  expect(result.stats.headings).toBe(1);
});

function host(children: object[], text = "Host"): Page {
  const main = {};
  return {
    evaluate: async () => ({ tree: element("body", text), title: "", url: "about:blank" }),
    mainFrame: () => main,
    frames: () => [main, ...children],
  } as unknown as Page;
}

type BrowserCapture = (args: unknown) => unknown;

function frames(count: number, evaluate: (fn: BrowserCapture, args: unknown) => unknown) {
  const calls = { inspected: 0, disposed: 0, evaluated: 0 };
  const children = Array.from({ length: count }, () => ({
    isDetached: () => false,
    frameElement: async () => {
      calls.inspected++;
      return {
        evaluate: async () => ({ visible: true, title: "", src: "" }),
        dispose: async () => {
          calls.disposed++;
        },
      };
    },
    evaluate: async (fn: BrowserCapture, args: unknown) => {
      calls.evaluated++;
      return evaluate(fn, args);
    },
  }));
  return { children, calls };
}

function child() {
  return {
    tree: element("body", "Child content"),
    title: "Widget",
    url: "about:blank",
    usage: { work: 2, chars: 34, truncated: false },
  };
}

// Run the actual serialized browser callback against an instrumented DOM, without a browser.
function capture(
  fn: BrowserCapture,
  args: unknown,
  childNodes: Iterable<object>,
  attributes: Iterable<object> = [],
  options: { title?: string; url?: string; shadowRoot?: object; tagName?: string } = {},
) {
  return runInNewContext(`(${fn.toString()})(args)`, {
    args,
    performance,
    Node: { TEXT_NODE: 3, ELEMENT_NODE: 1 },
    HTMLInputElement: class {
      checked = false;
    },
    document: {
      title: options.title ?? "Widget",
      body: {
        nodeType: 1,
        tagName: options.tagName ?? "BODY",
        hasAttribute: () => false,
        getAttribute: () => null,
        attributes,
        shadowRoot: options.shadowRoot ?? null,
        childNodes,
      },
    },
    window: { getComputedStyle: () => ({}), location: { href: options.url ?? "about:blank" } },
  }) as { tree: SemanticElementNode; title: string; url: string; usage: { chars: number } };
}

function treeChars(node: SemanticDomNode): number {
  if (node.kind === "text") {
    return node.text.length;
  }
  const attrs = Object.entries(node.attrs).reduce(
    (sum, [name, value]) => sum + name.length + value.length,
    0,
  );
  return node.tag.length + attrs + node.children.reduce((sum, item) => sum + treeChars(item), 0);
}

// Measure both callback results before the executor can discard, scrub or render them.
function measuredFrame(sizes: number[], textLength: number, fieldLength = 4_096) {
  const field = "m".repeat(fieldLength);
  return {
    isDetached: () => false,
    frameElement: async () => ({
      evaluate: async (fn: BrowserCapture, cap: number) => {
        const meta = runInNewContext(`(${fn.toString()})(el, cap)`, {
          el: {
            hasAttribute: () => false,
            getAttribute: (name: string) => (name === "title" || name === "src" ? field : null),
            getBoundingClientRect: () => ({ width: 1, height: 1 }),
          },
          window: { getComputedStyle: () => ({}) },
          cap,
        }) as { title: string; src: string };
        sizes.push(meta.title.length + meta.src.length);
        return meta;
      },
      dispose: async () => {},
    }),
    evaluate: async (fn: BrowserCapture, args: unknown) => {
      const nodes = [{ nodeType: 3, textContent: "x".repeat(textLength) }];
      const dom = capture(fn, args, nodes, [], { title: field, url: field });
      const chars = treeChars(dom.tree) + dom.title.length + dom.url.length;
      sizes[sizes.length - 1] = (sizes.at(-1) ?? 0) + chars;
      return dom;
    },
  };
}

for (const format of ["markdown", "html"]) {
  const marker = format === "markdown" ? "\n\n...[truncated]" : "\n<!-- truncated -->";
  const extract = async (page: Page, maxChars?: number) => {
    const options = maxChars === undefined ? {} : { maxChars };
    return format === "markdown"
      ? (await getPageMarkdown(page, options)).markdown
      : await getCleanHTML(page, options);
  };

  test(`${format} skips all 16 eligible frames when the host uses the output budget`, async () => {
    const { children, calls } = frames(16, child);
    const result = await extract(host(children, "A long host document with no room left"), 24);
    expect(result).toHaveLength(24);
    expect(result.endsWith(marker)).toBe(true);
    expect(calls).toEqual({ inspected: 0, disposed: 0, evaluated: 0 });
  });

  test(`${format} honors zero and sub-marker caps even for an oversized host`, async () => {
    const { children, calls } = frames(16, child);
    const page = host(children, "A long host document with no room left");
    for (const size of [0, 1, marker.length - 1]) {
      expect(await extract(page, size)).toHaveLength(size);
    }
    expect(calls.inspected).toBe(0);
  });

  test(`${format} reduces browser traversal when only a short prefix fits`, async () => {
    let transferred = 0;
    const { children, calls } = frames(16, (fn, args) => {
      const dom = capture(fn, args, [{ nodeType: 3, textContent: "x".repeat(100_000) }]);
      const text = dom.tree.children[0];
      transferred += text?.kind === "text" ? text.text.length : 0;
      return dom;
    });
    const result = await extract(host(children), 100);
    expect(result).toHaveLength(100);
    expect(result.endsWith(marker)).toBe(true);
    expect(transferred).toBeGreaterThan(0);
    expect(transferred).toBeLessThan(2_000);
    expect(calls.evaluated).toBe(1);
  });

  test(`${format} stops between frames and accounts for wrappers and separators`, async () => {
    const { children, calls } = frames(16, child);
    const single = await extract(host(children.slice(0, 1)));
    const result = await extract(host(children), single.length - 1);
    expect(result).toBe(single.slice(0, single.length - 1 - marker.length) + marker);
    expect(calls).toEqual({ inspected: 2, disposed: 2, evaluated: 2 });
  });

  test(`${format} has a finite default frame count`, async () => {
    const { children, calls } = frames(64, child);
    const result = await extract(host(children));
    expect(calls).toEqual({ inspected: 8, disposed: 8, evaluated: 8 });
    expect(result.split("Child content")).toHaveLength(9);
    expect(result.endsWith(marker)).toBe(true);
  });

  test(`${format} includes all four metadata fields in each transfer budget`, async () => {
    const sizes: number[] = [];
    const page = host(Array.from({ length: 4 }, () => measuredFrame(sizes, 65_532)));
    const result = await extract(page);
    expect(sizes.reduce((sum, size) => sum + size, 0)).toBe(262_144);
    expect(sizes).toEqual([65_536, 65_536, 65_536, 65_536]);
    expect(result).toContain("m".repeat(4_096));
    expect(result).toContain("x".repeat(49_148));
    expect(result).not.toContain("x".repeat(49_149));
    expect(result.endsWith(marker)).toBe(true);
  });

  test(`${format} drops overlong metadata whole and keeps useful content`, async () => {
    const sizes: number[] = [];
    const result = await extract(host([measuredFrame(sizes, 20, 4_097)]));
    expect(sizes).toEqual([24]);
    expect(result).toContain("x".repeat(20));
    expect(result).not.toContain("mm");
    expect(result.endsWith(marker)).toBe(false);
  });

  test(`${format} bounds both callbacks after a partial capture near exhaustion`, async () => {
    for (const left of [47, 3]) {
      const sizes: number[] = [];
      const page = host([
        ...Array.from({ length: 3 }, () => measuredFrame(sizes, 65_532)),
        measuredFrame(sizes, 49_148 - left),
        measuredFrame(sizes, 100),
        measuredFrame(sizes, 100),
      ]);
      const result = await extract(page);
      expect(sizes).toEqual([65_536, 65_536, 65_536, 65_536 - left, ...(left === 47 ? [47] : [])]);
      expect(result.endsWith(marker)).toBe(true);
    }
  });

  test(`${format} charges detached metadata and failed inspections and captures`, async () => {
    const sizes: number[] = [];
    const detached = { ...measuredFrame(sizes, 0), isDetached: () => sizes.length > 0 };
    const failedInspection = {
      isDetached: () => false,
      frameElement: async () => ({
        evaluate: async () => {
          throw new Error("Navigation");
        },
        dispose: async () => {},
      }),
    };
    const failedCapture = {
      ...measuredFrame(sizes, 0),
      evaluate: async () => {
        throw new Error("Navigation");
      },
    };
    const page = host([
      detached,
      failedInspection,
      failedCapture,
      ...Array.from({ length: 4 }, () => measuredFrame(sizes, 65_532)),
    ]);
    const result = await extract(page);
    // The rejected calls keep 8,192 and 57,344 characters respectively.
    expect(sizes).toEqual([8_192, 8_192, 65_536, 65_536, 49_152]);
    expect(result.endsWith(marker)).toBe(true);
  });

  test(`${format} bounds a single text node and shared capture size before transfer`, async () => {
    const sizes: number[] = [];
    const textContent = "x".repeat(300_000);
    const { children } = frames(16, (fn, args) => {
      const dom = capture(fn, args, [{ nodeType: 3, textContent }]);
      const text = dom.tree.children[0];
      sizes.push(text?.kind === "text" ? text.text.length : 0);
      return dom;
    });
    const result = await extract(host(children));
    expect(sizes[0]).toBeGreaterThan(0);
    expect(Math.max(...sizes)).toBeLessThanOrEqual(65_536);
    expect(sizes.reduce((sum, size) => sum + size, 0)).toBeLessThanOrEqual(262_144);
    expect(sizes.length).toBeLessThan(8);
    expect(result.endsWith(marker)).toBe(true);
  });

  test(`${format} charges large attributes even on skipped blank frames`, async () => {
    for (const meta of [
      { title: "", url: "" },
      { title: "Widget", url: "about:blank" },
    ]) {
      const value = "x".repeat(65_530 - meta.title.length - meta.url.length);
      const sizes: number[] = [];
      const { children, calls } = frames(16, (fn, args) => {
        const dom = capture(fn, args, [], [{ name: "id", value }], meta);
        sizes.push(treeChars(dom.tree) + dom.title.length + dom.url.length);
        return dom;
      });
      const result = await extract(host(children));
      expect(calls.evaluated).toBe(4);
      expect(sizes).toEqual([65_536, 65_536, 65_536, 65_536]);
      expect(result.endsWith(marker)).toBe(true);
      expect(result).not.toContain("iframe");
    }
  });

  test(`${format} counts synthetic roots, shadow wrappers and lowercased tags`, async () => {
    const sizes: number[] = [];
    const charged: number[] = [];
    const options = [
      { tagName: "SCRIPT" },
      { tagName: "X-İ".repeat(20_000) },
      { shadowRoot: { childNodes: [{ nodeType: 3, textContent: "x".repeat(65_532) }] } },
    ];
    const { children } = frames(options.length, (fn, args) => {
      const dom = capture(fn, args, [], [], options[sizes.length]);
      sizes.push(treeChars(dom.tree) + dom.title.length + dom.url.length);
      charged.push(dom.usage.chars);
      return dom;
    });
    const result = await extract(host(children));
    expect(sizes).toEqual([21, 21, 65_536]);
    expect(charged).toEqual(sizes);
    expect(result.endsWith(marker)).toBe(true);
  });

  test(`${format} charges ignored nodes and attributes against traversal limits`, async () => {
    let visited = 0;
    function* noisyList(item: object) {
      for (let i = 0; i < 20_000; i++) {
        visited++;
        yield item;
      }
    }
    const { children, calls } = frames(16, (fn, args) => {
      return capture(
        fn,
        args,
        noisyList({ nodeType: 8 }),
        visited === 0 ? noisyList({ name: "id", value: "" }) : [],
      );
    });
    await extract(host(children));
    expect(visited).toBeGreaterThan(0);
    expect(visited).toBeLessThanOrEqual(16_384);
    expect(calls.evaluated).toBeLessThan(8);
    expect(calls.disposed).toBe(calls.inspected);
  });
}

test("pure markdown honors caps shorter than the marker", () => {
  const tree = element("body", "A long host document with no room left");
  for (const maxChars of [0, 5]) {
    expect(renderSemanticTreeToMarkdown(tree, { maxChars }).charCount).toBe(maxChars);
  }
});

test("a late frame element is disposed without inspection after the deadline", async () => {
  const acquired = Promise.withResolvers<object>();
  const disposed = Promise.withResolvers<void>();
  let inspected = false;
  const page = host([{ isDetached: () => false, frameElement: () => acquired.promise }]);
  const { markdown } = await getPageMarkdown(page);
  expect(markdown).toBe("Host\n\n...[truncated]");
  acquired.resolve({
    evaluate: async () => {
      inspected = true;
    },
    dispose: async () => disposed.resolve(),
  });
  await disposed.promise;
  expect(inspected).toBe(false);
});

test("an inspection that finishes late keeps its reservation and releases its handle", async () => {
  const sizes: number[] = [];
  const pending = Promise.withResolvers<void>();
  const finished = Promise.withResolvers<void>();
  const disposed = Promise.withResolvers<void>();
  const handle = await measuredFrame(sizes, 0).frameElement();
  const stalled = {
    isDetached: () => false,
    frameElement: async () => ({
      evaluate: async (fn: BrowserCapture, cap: number) => {
        await pending.promise;
        const meta = await handle.evaluate(fn, cap);
        finished.resolve();
        return meta;
      },
      dispose: async () => disposed.resolve(),
    }),
  };
  const page = host([stalled, ...Array.from({ length: 4 }, () => measuredFrame(sizes, 65_532))]);
  const { markdown } = await getPageMarkdown(page);
  await disposed.promise;
  expect(sizes).toEqual([65_536, 65_536, 65_536, 57_344]);
  pending.resolve();
  await finished.promise;
  expect(sizes).toEqual([65_536, 65_536, 65_536, 57_344, 8_192]);
  expect(markdown.endsWith("...[truncated]")).toBe(true);
});
