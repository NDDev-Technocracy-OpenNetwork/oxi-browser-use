// SPDX-License-Identifier: Apache-2.0

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import {
  evaluateMarkdownFidelity,
  type FixtureServer,
  startFixtureServer,
} from "../../../benchmarks/src/fixtures.ts";
import {
  captureAccessibilitySnapshot,
  captureCleanScreenshot,
  createDebugger,
  createEditor,
  ExecutorEngine,
  getCleanHTML,
  getLatestLogs,
  getPageMarkdown,
  getReactComponentInfo,
  getStylesForLocator,
  handoff,
  inspect,
  launchIsolatedSandboxedBrowser,
  probeSandboxedBrowserAvailability,
  refToLocator,
  releasePage,
  resolveContainedArtifactPath,
  SessionDownloads,
  screenshotWithAccessibilityLabels,
  waitForPageLoad,
} from "./index.ts";

let fixtureServer: FixtureServer | null = null;
let browserAvailable = false;

beforeAll(async () => {
  const probe = await probeSandboxedBrowserAvailability();
  browserAvailable = probe.available;
  if (browserAvailable) {
    fixtureServer = startFixtureServer();
  }
}, 30_000);

afterAll(() => {
  fixtureServer?.close();
});

describe("isolated sandboxed Chromium executor E2E (chromiumSandbox: true)", () => {
  test("snapshots light DOM, nested Shadow DOM, and iframes with working e1..eN refs", async () => {
    if (!browserAvailable || fixtureServer === null) {
      return;
    }
    const handle = await launchIsolatedSandboxedBrowser({
      headless: true,
      autoDetectChannel: true,
    });
    try {
      await handle.page.goto(`${fixtureServer.url}/shadow-iframe`);
      await waitForPageLoad(handle.page, { networkIdleMs: 100 });

      const snap = await captureAccessibilitySnapshot(handle.page, {
        cdpSessions: handle.session.cdpSessions,
      });

      expect(snap.frameCount).toBeGreaterThanOrEqual(2);
      expect(snap.shadowElementCount).toBeGreaterThanOrEqual(1);

      const shadowInput = Array.from(snap.refs.values()).find((r) =>
        r.name.includes("Filter Shadow Items"),
      );
      const shadowBtn = Array.from(snap.refs.values()).find((r) =>
        r.name.includes("Apply Shadow Filter"),
      );
      const nestedBtn = Array.from(snap.refs.values()).find((r) =>
        r.name.includes("Approve Nested"),
      );
      const iframeBtn = Array.from(snap.refs.values()).find((r) =>
        r.name.includes("Confirm Invoice"),
      );

      expect(shadowInput).toBeDefined();
      expect(shadowBtn).toBeDefined();
      expect(nestedBtn).toBeDefined();
      expect(iframeBtn).toBeDefined();

      if (shadowInput && shadowBtn && nestedBtn && iframeBtn) {
        await refToLocator(handle.page, shadowInput.ref, snap.refs).fill("alpha");
        await refToLocator(handle.page, shadowBtn.ref, snap.refs).click();
        await refToLocator(handle.page, nestedBtn.ref, snap.refs).click();
        await refToLocator(handle.page, iframeBtn.ref, snap.refs).click();
      }

      const afterSnap = await captureAccessibilitySnapshot(handle.page, {
        cdpSessions: handle.session.cdpSessions,
        previousSnapshot: snap.fullText,
      });
      expect(afterSnap.fullText).toContain("Shadow filter applied: alpha");
      expect(afterSnap.fullText).toContain("Nested Approved");
      expect(afterSnap.fullText).toContain("Invoice confirmed: INV-DEFAULT");
    } finally {
      await handle.close();
    }
  }, 30_000);

  test("captures high-DPR clean & labeled screenshots under strict CSP with zero clipped badges", async () => {
    if (!browserAvailable || fixtureServer === null) {
      return;
    }
    const handle = await launchIsolatedSandboxedBrowser({
      headless: true,
      autoDetectChannel: true,
      viewport: { width: 800, height: 600 },
      deviceScaleFactor: 2,
    });
    try {
      await handle.page.goto(`${fixtureServer.url}/dashboard`);
      await waitForPageLoad(handle.page, { networkIdleMs: 100 });
      await handle.page.evaluate(() => window.scrollTo(0, 150));

      const clean = await captureCleanScreenshot(handle.page, {
        artifactsDir: handle.session.artifactsDir,
        outputPath: "shots/clean.png",
        cdpSessions: handle.session.cdpSessions,
      });
      expect(clean.pixelWidth).toBe(1600);
      expect(clean.pixelHeight).toBe(1200);
      expect(clean.dprDimensionMatch).toBe(true);
      expect(clean.scrollPreserved).toBe(true);
      expect(clean.scrollOffset.y).toBe(150);
      expect(clean.path !== undefined && existsSync(clean.path)).toBe(true);

      const labeled = await screenshotWithAccessibilityLabels(handle.page, {
        artifactsDir: handle.session.artifactsDir,
        outputPath: "shots/labeled.png",
        cdpSessions: handle.session.cdpSessions,
      });
      expect(labeled.pixelWidth).toBe(1600);
      expect(labeled.pixelHeight).toBe(1200);
      expect(labeled.dprDimensionMatch).toBe(true);
      expect(labeled.scrollPreserved).toBe(true);
      expect(labeled.clippedBadgeCount).toBe(0);
      expect(labeled.badges.some((b) => b.name.includes("Fully Clipped Off Card"))).toBe(false);
      // Overlay must be removed from DOM after screenshot capture.
      const remainingOverlays = await handle.page.locator('[data-oxi-a11y-overlay="1"]').count();
      expect(remainingOverlays).toBe(0);

      // fullPage labeled capture measures full document dimensions and labels below-fold elements.
      const fullLabeled = await screenshotWithAccessibilityLabels(handle.page, {
        fullPage: true,
        artifactsDir: handle.session.artifactsDir,
        outputPath: "shots/labeled-full.png",
        cdpSessions: handle.session.cdpSessions,
      });
      expect(fullLabeled.pixelWidth).toBe(1600);
      expect(fullLabeled.pixelHeight).toBe(4400);
      expect(fullLabeled.expectedPixelWidth).toBe(1600);
      expect(fullLabeled.expectedPixelHeight).toBe(4400);
      expect(fullLabeled.dprDimensionMatch).toBe(true);
      expect(fullLabeled.scrollPreserved).toBe(true);
      expect(fullLabeled.clippedBadgeCount).toBe(0);
      expect(fullLabeled.badges.some((b) => b.name.includes("Below Fold Submit"))).toBe(true);
      expect(fullLabeled.badges.some((b) => b.name.includes("Fully Clipped Off Card"))).toBe(false);
      expect(fullLabeled.path !== undefined && existsSync(fullLabeled.path)).toBe(true);
      if (process.platform !== "win32" && fullLabeled.path !== undefined) {
        expect(lstatSync(fullLabeled.path).mode & 0o777).toBe(0o600);
      }
      expect(await handle.page.locator('[data-oxi-a11y-overlay="1"]').count()).toBe(0);

      // Strict CSP (`style-src 'none'; style-src-attr 'none'`) must still render cleanly.
      await handle.page.goto(`${fixtureServer.url}/dashboard-strict-csp`);
      const strictLabeled = await screenshotWithAccessibilityLabels(handle.page, {
        cdpSessions: handle.session.cdpSessions,
      });
      expect(strictLabeled.dprDimensionMatch).toBe(true);
      expect(strictLabeled.clippedBadgeCount).toBe(0);
    } finally {
      await handle.close();
    }
  }, 30_000);

  test("extracts pure-DOM Shadow-piercing Markdown, clean HTML, inspect metadata & persistent logs", async () => {
    if (!browserAvailable || fixtureServer === null) {
      return;
    }
    const handle = await launchIsolatedSandboxedBrowser({
      headless: true,
      autoDetectChannel: true,
    });
    try {
      await handle.page.goto(`${fixtureServer.url}/docs-markdown`);
      await waitForPageLoad(handle.page, { networkIdleMs: 100 });
      const rawHtml = await handle.page.content();

      const t0 = performance.now();
      const md = await getPageMarkdown(handle.page);
      const fidelity = evaluateMarkdownFidelity(md.markdown, rawHtml, performance.now() - t0);

      expect(fidelity.score).toBeGreaterThanOrEqual(0.99);
      expect(fidelity.bloatLeaks).toEqual([]);
      expect(fidelity.shadowDomCaptured).toBe(true);
      expect(fidelity.tokenReductionPct).toBeGreaterThan(50);

      const cleanHtml = await getCleanHTML(handle.page, { selector: "main" });
      expect(cleanHtml).toContain("<h1>Oxi Browser Use Architecture Reference</h1>");
      expect(cleanHtml).not.toContain("<script");

      await handle.page.goto(`${fixtureServer.url}/dashboard`);
      const panelInspect = await inspect(handle.page, "#scroll-panel");
      expect(panelInspect.scroll.hasVerticalOverflow).toBe(true);
      expect(panelInspect.computedStyles.overflow).toBe("auto");

      // Logs survive page navigation and fold consecutive duplicates.
      await handle.page.goto(`${fixtureServer.url}/mutations`);
      await handle.page.locator("#btn-toast").click();
      await handle.page.goto(`${fixtureServer.url}/form`);
      const logs = getLatestLogs(handle.session, { foldConsecutive: true });
      const heartbeat = logs.find((entry) => entry.text === "toast-heartbeat");
      expect(heartbeat).toBeDefined();
      expect(heartbeat?.count).toBe(3);

      // Child iframe extraction on /product-shadow-iframe (Markdown + Clean HTML).
      await handle.page.goto(`${fixtureServer.url}/product-shadow-iframe`);
      await waitForPageLoad(handle.page, { networkIdleMs: 100 });
      const productMd = await getPageMarkdown(handle.page);
      expect(productMd.markdown).toContain("Embedded Warranty Addendum");
      expect(productMd.markdown).toContain("99.95% uptime SLA");
      expect(productMd.markdown).toContain("30-day enterprise refund window");
      const productHtml = await getCleanHTML(handle.page);
      expect(productHtml).toContain("<iframe");
      expect(productHtml).toContain("Embedded Warranty Addendum");

      // Contained absolute artifact path from resolveContainedArtifactPath() succeeds.
      const absShotPath = resolveContainedArtifactPath(
        handle.session.artifactsDir,
        "shots/abs-clean.png",
      );
      const absClean = await captureCleanScreenshot(handle.page, {
        artifactsDir: handle.session.artifactsDir,
        outputPath: absShotPath,
        cdpSessions: handle.session.cdpSessions,
      });
      expect(absClean.path).toBe(absShotPath);
      expect(existsSync(absShotPath)).toBe(true);

      // Live role="alert" container preserved in accessibility snapshot.
      await handle.page.goto(`${fixtureServer.url}/form`);
      await handle.page.locator("#btn-step1-next").click();
      const alertSnap = await captureAccessibilitySnapshot(handle.page, {
        cdpSessions: handle.session.cdpSessions,
      });
      expect(alertSnap.fullText).toContain("- alert");
      expect(alertSnap.fullText).toContain("Full Name is required");
    } finally {
      await handle.close();
    }
  }, 30_000);

  test("DevTools suite: debugger, editor, CSS styles, React Fiber (redacted), downloads & bridge hooks", async () => {
    if (!browserAvailable || fixtureServer === null) {
      return;
    }
    const handle = await launchIsolatedSandboxedBrowser({
      headless: true,
      autoDetectChannel: true,
    });
    try {
      const dbg = await createDebugger(handle.page, { cdpSessions: handle.session.cdpSessions });
      const editor = await createEditor(handle.page, { cdpSessions: handle.session.cdpSessions });
      try {
        await handle.page.goto(`${fixtureServer.url}/react-devtools`);
        await waitForPageLoad(handle.page, { networkIdleMs: 100 });

        const scripts = dbg.listScripts("react-devtools.js");
        expect(scripts.length).toBeGreaterThanOrEqual(1);

        const readRes = await editor.readScript("react-devtools.js", { startLine: 1, endLine: 6 });
        expect(readRes.source).toContain("computeSubtotal");

        const searchHits = await editor.searchInScripts("computeSubtotal");
        expect(searchHits.length).toBeGreaterThanOrEqual(1);

        const styles = await getStylesForLocator(handle.page, "#checkout-summary", {
          cdpSessions: handle.session.cdpSessions,
        });
        expect(styles.inlineStyles["font-weight"]).toBe("700");
        expect(styles.matchedRules.some((r) => r.selector.includes(".checkout-card"))).toBe(true);
        expect(styles.computedStyles.color).toBe("rgb(15, 23, 42)");

        const reactInfo = await getReactComponentInfo(
          handle.page,
          '[data-testid="checkout-summary"]',
        );
        expect(reactInfo.found).toBe(true);
        expect(reactInfo.componentName).toBe("CheckoutSummary");
        expect(reactInfo.ownerStack).toEqual(["CheckoutSummary", "CartPanel", "App"]);
        expect(reactInfo.props?.currency).toBe("USD");
        expect(reactInfo.props?.secretToken).toBe("[REDACTED]");
        expect(reactInfo.hooksCount).toBe(3);
        expect(reactInfo.source?.fileName).toBe("src/components/CheckoutSummary.tsx");

        // Test isolated downloads inside contained session directory.
        const downloads = new SessionDownloads(handle.session.downloadsDir);
        await downloads.attachPage(handle.page, handle.session.cdpSessions);
        const dlPromise = downloads.waitForDownload({ timeoutMs: 5_000 });
        await handle.page.evaluate((dlUrl: string) => {
          const a = document.createElement("a");
          a.href = dlUrl;
          a.download = "report-2026.csv";
          document.body.appendChild(a);
          a.click();
        }, `${fixtureServer.url}/download-sample`);
        const dl = await dlPromise;
        expect(existsSync(dl.savedPath)).toBe(true);
        expect(dl.savedPath.startsWith(handle.session.downloadsDir)).toBe(true);
        expect(readFileSync(dl.savedPath, "utf8")).toContain("surviving_tabs,0");

        // Bridge hooks: handoff() & releasePage()
        const handoffRes = await handoff(handle.session, {
          reason: "Owner verification test",
          instructions: "Confirm synthetic check",
        });
        expect(handoffRes.status).toBe("requested");
        // Card cleaned up after handoff returns.
        expect(await handle.page.locator('[data-oxi-handoff-card="1"]').count()).toBe(0);

        const releaseRes = await releasePage(handle.session, {
          reason: "test complete",
          keepTabOpen: true,
        });
        expect(releaseRes.released).toBe(true);

        // ExecutorEngine integration running a snippet against the live session.
        const engine = new ExecutorEngine({ session: handle.session });
        const execRes = await engine.execute({
          id: "live-1",
          code: `
            const info = await getReactComponentInfo('[data-testid="checkout-summary"]');
            return info.componentName;
          `,
        });
        expect(execRes.ok).toBe(true);
        expect(execRes.output).toBe("CheckoutSummary");
        expect(execRes.steps.some((s) => s.name === "getReactComponentInfo")).toBe(true);

        // Timed-out execution detaches per-execution CDP helpers cleanly and preserves state.
        const timedOutExec = await engine.execute({
          id: "live-timeout-cleanup",
          timeout_ms: 80,
          code: `
            state.beforeAbort = "kept";
            const execDbg = await createDebugger();
            const execEditor = await createEditor();
            state.scriptCount = execDbg.listScripts().length + execEditor.listScripts().length;
            await new Promise((resolve) => setTimeout(resolve, 2_000));
            return "never";
          `,
        });
        expect(timedOutExec.ok).toBe(false);
        expect(timedOutExec.aborted).toBe(true);
        expect(timedOutExec.timed_out).toBe(true);
        expect(engine.state.beforeAbort).toBe("kept");
      } finally {
        await editor.dispose();
        await dbg.dispose();
      }
    } finally {
      await handle.close();
    }
  }, 30_000);
});
