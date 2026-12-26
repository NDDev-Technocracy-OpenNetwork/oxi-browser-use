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
    usage: { work: 2, chars: 17, truncated: false },
  };
}

// Run the actual serialized browser callback against an instrumented DOM, without a browser.
function capture(
  fn: BrowserCapture,
  args: unknown,
  childNodes: Iterable<object>,
  attributes: Iterable<object> = [],
) {
  return runInNewContext(`(${fn.toString()})(args)`, {
    args,
    performance,
    Node: { TEXT_NODE: 3, ELEMENT_NODE: 1 },
    HTMLInputElement: class {
      checked = false;
    },
    document: {
      title: "Widget",
      body: {
        nodeType: 1,
        tagName: "BODY",
        hasAttribute: () => false,
        getAttribute: () => null,
        attributes,
        shadowRoot: null,
        childNodes,
      },
    },
    window: { getComputedStyle: () => ({}), location: { href: "about:blank" } },
  }) as { tree: SemanticElementNode };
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
    const value = "x".repeat(65_530);
    const { children, calls } = frames(16, (fn, args) =>
      capture(fn, args, [], [{ name: "id", value }]),
    );
    const result = await extract(host(children));
    expect(calls.evaluated).toBe(4);
    expect(result.endsWith(marker)).toBe(true);
    expect(result).not.toContain("iframe");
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
