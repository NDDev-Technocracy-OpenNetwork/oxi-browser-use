// SPDX-License-Identifier: Apache-2.0

import { describe, expect, test } from "bun:test";
import {
  copyFileSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inflateSync } from "node:zlib";
import { readPngDimensions } from "../../../packages/executor/src/index.ts";
import {
  AGENT_BENCH_ARMS,
  AGENT_BENCH_BRIDGE_ARMS,
  type AgentBenchAnswers,
  type AgentBenchGroundTruth,
  appendBoundedTail,
  type BridgeArmBackend,
  type BridgeCleanupReport,
  type BridgeTelemetryEvent,
  buildAgentBenchComparisonReport,
  buildBlindTaskMarkdown,
  buildToolGuideMarkdown,
  DEFAULT_BRIDGE_TIMEOUT_MS,
  formatAgentBenchMarkdownReport,
  generateAgentBenchGroundTruth,
  gradeAgentBenchArm,
  isChromeCmdline,
  isSandboxDisabledInCmdline,
  parseProcCmdline,
  prepareAgentBenchWorkspace,
  renderCanvasBadgePng,
  runAgentBenchCli,
  type ServerLedgerSnapshot,
  sendBridgeRequest,
  startAgentBenchServer,
  startBridgeSocketServer,
  validateGroundTruthIsolation,
} from "./index.ts";

const CHROME_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/161.0.0.0 Safari/537.36";

function buildPerfectAnswers(gt: AgentBenchGroundTruth): AgentBenchAnswers {
  return {
    T1: {
      releaseCode: gt.tasks.T1.releaseCode,
      slaTarget: gt.tasks.T1.slaTarget,
      overrideCode: gt.tasks.T1.overrideCode,
      effectiveDate: gt.tasks.T1.effectiveDate,
      decoysAbsent: true,
    },
    T2: {
      pipeRegion: gt.tasks.T2.pipeRegion,
      page2TopService: gt.tasks.T2.page2TopService,
      page2ErrorSum: gt.tasks.T2.page2ErrorSum,
    },
    T3: {
      validationRule: gt.tasks.T3.validationRule,
      receiptCode: gt.tasks.T3.receiptCode,
    },
    T4: {
      slottedSla: gt.tasks.T4.slottedSla,
      confirmationToken: gt.tasks.T4.confirmationToken,
    },
    T5: {
      invoiceId: gt.tasks.T5.invoiceId,
      invoiceTotal: gt.tasks.T5.invoiceTotal,
      warrantyWindow: gt.tasks.T5.warrantyWindow,
      approvalHash: gt.tasks.T5.approvalHash,
    },
    T6: {
      canvasCode: gt.tasks.T6.canvasCode,
      visibleCardButton: gt.tasks.T6.visibleCardButton,
      cspViolations: 0,
    },
    T7: {
      finalUrl: gt.tasks.T7.finalUrl,
      finalToken: gt.tasks.T7.finalToken,
    },
    T8: {
      finalPath: gt.tasks.T8.finalPath,
      incidentId: gt.tasks.T8.incidentId,
      rootCauseCode: gt.tasks.T8.rootCauseCode,
    },
    T9: {
      consoleErrorCode: gt.tasks.T9.consoleErrorCode,
      uncaughtFunctionName: gt.tasks.T9.uncaughtFunctionName,
      failedEndpoint: gt.tasks.T9.failedEndpoint,
      failedStatus: gt.tasks.T9.failedStatus,
      responseErrorCode: gt.tasks.T9.responseErrorCode,
    },
    T10: {
      popupDetailToken: gt.tasks.T10.popupDetailToken,
      blankPopupToken: gt.tasks.T10.blankPopupToken,
    },
  };
}

function buildAuthenticLedger(
  gt: AgentBenchGroundTruth,
  baseTimestampMs = Date.now(),
): ServerLedgerSnapshot {
  const now = baseTimestampMs;
  const primaryRoutes = [
    "/report",
    "/ledger",
    "/onboarding",
    "/components",
    "/billing",
    "/visual-status",
    "/redirect-final",
    "/spa",
    "/diagnostics",
    "/popups",
    "/popup-detail",
    "/popup-blank",
  ];
  return {
    seed: gt.seed,
    primaryUrl: gt.primaryUrl,
    crossOriginUrl: gt.crossOriginUrl,
    requests: [
      ...primaryRoutes.map((pathname) => ({
        timestampMs: now,
        origin: "primary" as const,
        method: "GET",
        pathname,
        search: "",
        status: 200,
        userAgent: CHROME_UA,
        hasJsCookie: true,
        hasBrowserUa: true,
      })),
      {
        timestampMs: now,
        origin: "cross-origin",
        method: "GET",
        pathname: "/widget-invoice",
        search: "",
        status: 200,
        userAgent: CHROME_UA,
        hasJsCookie: true,
        hasBrowserUa: true,
        secFetchDest: "iframe",
        servedInIframe: true,
      },
    ],
    beacons: [
      ...primaryRoutes.map((route) => ({
        timestampMs: now,
        origin: "primary" as const,
        route,
        userAgent: CHROME_UA,
        hasJsCookie: true,
        hasBrowserUa: true,
      })),
      {
        timestampMs: now,
        origin: "cross-origin",
        route: "/widget-invoice",
        userAgent: CHROME_UA,
        hasJsCookie: true,
        hasBrowserUa: true,
      },
    ],
    onboardingSubmissions: [
      {
        timestampMs: now,
        fullName: "Elena Vance",
        workEmail: `elena@${gt.tasks.T3.requiredDomain}`,
        plan: gt.tasks.T3.expectedPlan,
        complianceRegion: gt.tasks.T3.expectedComplianceRegion,
        residency: gt.tasks.T3.expectedResidency,
        orgName: gt.tasks.T3.expectedOrgName,
        matched: true,
      },
    ],
    shadowConfirmations: [
      {
        timestampMs: now,
        code: gt.tasks.T4.releaseTag,
        matched: true,
      },
    ],
    invoiceApprovals: [
      {
        timestampMs: now,
        origin: "cross-origin",
        invoiceId: gt.tasks.T5.invoiceId,
        matched: true,
      },
    ],
    cspViolations: [],
    spaAcknowledgements: [
      {
        timestampMs: now,
        incidentId: gt.tasks.T8.incidentId,
        matched: true,
      },
    ],
    diagnosticProbes: [
      {
        timestampMs: now,
        sku: "pro",
        status: 503,
      },
    ],
  };
}

function buildSampleTelemetry(
  arm: "oxi" | "playwriter-ext",
  baseTimestampMs = Date.now() + 1_000,
): BridgeTelemetryEvent[] {
  return [
    {
      seq: 1,
      timestamp: new Date(baseTimestampMs).toISOString(),
      arm,
      action: "execute",
      requestChars: 180,
      responseTextChars: 1200,
      approxResponseTokens: 300,
      latencyMs: 40,
      isError: false,
      savedImages: [],
      rssMiB: 145.5,
    },
    {
      seq: 2,
      timestamp: new Date(baseTimestampMs + 500).toISOString(),
      arm,
      action: "execute",
      requestChars: 240,
      responseTextChars: 800,
      approxResponseTokens: 200,
      latencyMs: 120,
      isError: false,
      savedImages: [
        {
          path: "/tmp/t6-visual.png",
          width: 1600,
          height: 1200,
          bytes: 51_200,
          mimeType: "image/png",
        },
      ],
      rssMiB: 168.2,
    },
    {
      seq: 3,
      timestamp: new Date(baseTimestampMs + 1_000).toISOString(),
      arm,
      action: "execute",
      requestChars: 160,
      responseTextChars: 400,
      approxResponseTokens: 100,
      latencyMs: 60,
      isError: true,
      errorMessage: "transient selector timeout",
      savedImages: [],
      rssMiB: 160.0,
    },
  ];
}

describe("seeded dual-port synthetic ground-truth server", () => {
  test("is 100% deterministic for the same seed and produces distinct tokens across seeds", () => {
    const gtA1 = generateAgentBenchGroundTruth(
      1337,
      "http://127.0.0.1:4001",
      "http://127.0.0.1:4002",
    );
    const gtA2 = generateAgentBenchGroundTruth(
      1337,
      "http://127.0.0.1:4001",
      "http://127.0.0.1:4002",
    );
    const gtB = generateAgentBenchGroundTruth(
      9001,
      "http://127.0.0.1:4001",
      "http://127.0.0.1:4002",
    );

    expect(gtA1).toEqual(gtA2);
    expect(gtA1.tasks.T1.releaseCode).not.toBe(gtB.tasks.T1.releaseCode);
    expect(gtA1.tasks.T1.overrideCode).not.toBe(gtB.tasks.T1.overrideCode);
    expect(gtA1.tasks.T2.pipeRegion).not.toBe(gtB.tasks.T2.pipeRegion);
    expect(gtA1.tasks.T3.receiptCode).not.toBe(gtB.tasks.T3.receiptCode);
    expect(gtA1.tasks.T4.confirmationToken).not.toBe(gtB.tasks.T4.confirmationToken);
    expect(gtA1.tasks.T5.approvalHash).not.toBe(gtB.tasks.T5.approvalHash);
    expect(gtA1.tasks.T6.canvasCode).not.toBe(gtB.tasks.T6.canvasCode);
    expect(gtA1.tasks.T7.finalToken).not.toBe(gtB.tasks.T7.finalToken);
    expect(gtA1.tasks.T8.rootCauseCode).not.toBe(gtB.tasks.T8.rootCauseCode);
    expect(gtA1.tasks.T9.responseErrorCode).not.toBe(gtB.tasks.T9.responseErrorCode);
    expect(gtA1.tasks.T10.popupDetailToken).not.toBe(gtB.tasks.T10.popupDetailToken);
    expect(gtA1.tasks.T10.blankPopupToken).not.toBe(gtB.tasks.T10.blankPopupToken);
  });

  test("serves dual-port routes, strict CSP, non-leaking canvas, redirects, SPA, 503 API, OOPIF, and admin ledger", async () => {
    const server = startAgentBenchServer({ seed: 4242 });
    try {
      expect(server.primaryUrl.startsWith("http://127.0.0.1:")).toBe(true);
      expect(server.crossOriginUrl.startsWith("http://127.0.0.1:")).toBe(true);
      expect(server.primaryPort).not.toBe(server.crossOriginPort);
      expect(server.adminPort).not.toBe(server.primaryPort);
      expect(server.adminPort).not.toBe(server.crossOriginPort);

      const gt = server.groundTruth;
      expect(server.jsChallengeNonce.length).toBeGreaterThanOrEqual(16);
      const browserHeaders = {
        "user-agent": CHROME_UA,
        cookie: `oxi_bench_js=${server.jsChallengeNonce}`,
      };

      // Static legacy cookie oxi_bench_js=1 MUST be rejected by /api/beacon.
      await fetch(`${server.primaryUrl}/api/beacon?route=%2Fstatic-reject`, {
        headers: { "user-agent": CHROME_UA, cookie: "oxi_bench_js=1" },
      });
      // Runtime nonce via cookie OR query param c=<nonce> MUST be accepted.
      await fetch(
        `${server.primaryUrl}/api/beacon?route=%2Fnonce-query&c=${server.jsChallengeNonce}`,
        { headers: { "user-agent": CHROME_UA } },
      );

      // T1: 40-link nav, hidden decoys, and <dialog open> outside <main>
      const t1Res = await fetch(`${server.primaryUrl}/report`, { headers: browserHeaders });
      expect(t1Res.status).toBe(200);
      const t1Html = await t1Res.text();
      expect(t1Html).not.toContain(server.jsChallengeNonce);
      expect(t1Html).not.toContain("oxi_bench_js=1");
      expect((t1Html.match(/Directory Link \d+/g) ?? []).length).toBe(40);
      expect(t1Html).toContain(gt.tasks.T1.releaseCode);
      expect(t1Html).toContain(gt.tasks.T1.overrideCode);
      expect(t1Html).toContain("DECOY_COOKIE_4242");
      expect(t1Html).toContain("DECOY_CSS_NONE_4242");
      expect(t1Html).toContain("DECOY_VIS_HIDDEN_4242");
      expect(t1Html).toContain("DECOY_ARIA_4242");
      expect(t1Html.indexOf("<dialog open")).toBeGreaterThan(t1Html.indexOf("</main>"));

      // T2: colspan + literal pipe + ARIA grid
      const t2Html = await (
        await fetch(`${server.primaryUrl}/ledger`, { headers: browserHeaders })
      ).text();
      expect(t2Html).toContain('colspan="3"');
      expect(t2Html).toContain(gt.tasks.T2.pipeRegion);
      expect(t2Html).toContain('role="grid"');

      // T3: onboarding API rejects invalid payload and accepts valid enterprise submission
      const t3Bad = await fetch(`${server.primaryUrl}/api/onboarding`, {
        method: "POST",
        headers: { ...browserHeaders, "content-type": "application/json" },
        body: JSON.stringify({ plan: "starter", orgName: "wrong" }),
      });
      expect(t3Bad.status).toBe(400);
      const t3Ok = await fetch(`${server.primaryUrl}/api/onboarding`, {
        method: "POST",
        headers: { ...browserHeaders, "content-type": "application/json" },
        body: JSON.stringify({
          fullName: "Elena Vance",
          workEmail: `elena@${gt.tasks.T3.requiredDomain}`,
          plan: "enterprise",
          complianceRegion: "kz-residency",
          residency: "strict",
          orgName: gt.tasks.T3.expectedOrgName,
        }),
      });
      expect(t3Ok.status).toBe(200);
      expect(((await t3Ok.json()) as { receiptCode: string }).receiptCode).toBe(
        gt.tasks.T3.receiptCode,
      );

      // T4: nested Shadow DOM + API verification
      const t4Html = await (
        await fetch(`${server.primaryUrl}/components`, { headers: browserHeaders })
      ).text();
      expect(t4Html).toContain("bench-shell");
      expect(t4Html).toContain("bench-approval");
      expect(t4Html).toContain("SHADOW_DECOY_4242");
      const t4Bad = await fetch(`${server.primaryUrl}/api/shadow-confirm`, {
        method: "POST",
        headers: { ...browserHeaders, "content-type": "application/json" },
        body: JSON.stringify({ code: "WRONG" }),
      });
      expect(t4Bad.status).toBe(400);
      const t4Ok = await fetch(`${server.primaryUrl}/api/shadow-confirm`, {
        method: "POST",
        headers: { ...browserHeaders, "content-type": "application/json" },
        body: JSON.stringify({ code: gt.tasks.T4.releaseTag }),
      });
      expect(t4Ok.status).toBe(200);
      expect(((await t4Ok.json()) as { confirmationToken: string }).confirmationToken).toBe(
        gt.tasks.T4.confirmationToken,
      );

      // T5: true cross-origin OOPIF iframe on port2 with Sec-Fetch-Dest recording
      const t5Html = await (
        await fetch(`${server.primaryUrl}/billing`, { headers: browserHeaders })
      ).text();
      expect(t5Html).toContain(`src="${server.crossOriginUrl}/widget-invoice"`);
      const t5Frame = await (
        await fetch(`${server.crossOriginUrl}/widget-invoice`, {
          headers: { ...browserHeaders, "sec-fetch-dest": "iframe" },
        })
      ).text();
      expect(t5Frame).toContain(gt.tasks.T5.invoiceId);
      const t5Approve = await fetch(`${server.crossOriginUrl}/api/approve-invoice`, {
        method: "POST",
        headers: { ...browserHeaders, "content-type": "application/json" },
        body: JSON.stringify({ invoiceId: gt.tasks.T5.invoiceId }),
      });
      expect(t5Approve.status).toBe(200);
      expect(((await t5Approve.json()) as { approvalHash: string }).approvalHash).toBe(
        gt.tasks.T5.approvalHash,
      );

      // T6: strict CSP + server-rendered PNG visual-only canvas + zero text/char-code leak in JS
      const t6Res = await fetch(`${server.primaryUrl}/visual-status`, { headers: browserHeaders });
      expect(t6Res.status).toBe(200);
      const csp = t6Res.headers.get("content-security-policy") ?? "";
      expect(csp).toContain("img-src 'self'");
      expect(csp).toContain("style-src 'none'");
      expect(csp).toContain("style-src-attr 'none'");
      const t6Html = await t6Res.text();
      expect(t6Html).toContain('<canvas id="status-canvas" width="420" height="120">');
      expect(t6Html).not.toContain(gt.tasks.T6.canvasCode);
      const t6Js = await (
        await fetch(`${server.primaryUrl}/visual-canvas.js`, { headers: browserHeaders })
      ).text();
      expect(t6Js).not.toContain(gt.tasks.T6.canvasCode);
      expect(t6Js).not.toContain("fromCharCode");
      expect(t6Js).not.toContain("fillText");
      expect(t6Js).toContain("/visual-canvas.png");
      expect(t6Js).toContain("drawImage");
      const t6PngRes = await fetch(`${server.primaryUrl}/visual-canvas.png`, {
        headers: browserHeaders,
      });
      expect(t6PngRes.status).toBe(200);
      expect(t6PngRes.headers.get("content-type")).toBe("image/png");
      const t6PngBytes = new Uint8Array(await t6PngRes.arrayBuffer());
      expect(readPngDimensions(t6PngBytes)).toEqual({ width: 420, height: 120 });
      const pngAscii = Buffer.from(t6PngBytes).toString("latin1");
      expect(pngAscii).not.toContain(gt.tasks.T6.canvasCode);
      expect(pngAscii).not.toContain("tEXt");
      expect(pngAscii).not.toContain("iTXt");
      expect(pngAscii).not.toContain("zTXt");
      const t6Css = await (await fetch(`${server.primaryUrl}/visual.css`)).text();
      expect(t6Css).toContain("overflow: hidden");
      expect(t6Css).toContain(".clipped-off");

      // T7: 302 -> 307 -> stage -> final with cookie verification
      const hop0 = await fetch(`${server.primaryUrl}/redirect-entry?case=alpha`, {
        redirect: "manual",
        headers: browserHeaders,
      });
      expect(hop0.status).toBe(302);
      expect(hop0.headers.get("location")).toBe("/redirect-hop?step=1");
      const hop1Bad = await fetch(`${server.primaryUrl}/redirect-hop?step=1`, {
        redirect: "manual",
        headers: browserHeaders,
      });
      expect(hop1Bad.status).toBe(400);
      const hop1Ok = await fetch(`${server.primaryUrl}/redirect-hop?step=1`, {
        redirect: "manual",
        headers: {
          "user-agent": CHROME_UA,
          cookie: `oxi_bench_js=1; hop1=${gt.tasks.T7.hop1Cookie}`,
        },
      });
      expect(hop1Ok.status).toBe(307);
      expect(hop1Ok.headers.get("location")).toBe("/redirect-stage?step=2");
      const finalRes = await fetch(`${server.primaryUrl}/redirect-final?ok=1`, {
        headers: {
          "user-agent": CHROME_UA,
          cookie: `oxi_bench_js=1; hop1=${gt.tasks.T7.hop1Cookie}; hop2=${gt.tasks.T7.hop2Cookie}`,
        },
      });
      expect(finalRes.status).toBe(200);
      expect(await finalRes.text()).toContain(gt.tasks.T7.finalToken);

      // T8: SPA incidents filter + ack
      const spaFiltered = await fetch(`${server.primaryUrl}/api/spa/incidents?severity=critical`, {
        headers: browserHeaders,
      });
      expect(spaFiltered.status).toBe(200);
      const spaJson = (await spaFiltered.json()) as {
        incidents: { id: string; rootCauseCode: string }[];
      };
      expect(spaJson.incidents).toHaveLength(1);
      expect(spaJson.incidents[0]?.id).toBe(gt.tasks.T8.incidentId);
      const spaAck = await fetch(`${server.primaryUrl}/api/spa/ack`, {
        method: "POST",
        headers: { ...browserHeaders, "content-type": "application/json" },
        body: JSON.stringify({ incidentId: gt.tasks.T8.incidentId }),
      });
      expect(spaAck.status).toBe(200);

      // T9: HTTP 503 JSON error body NOT present in /diagnostics HTML
      const t9Html = await (
        await fetch(`${server.primaryUrl}/diagnostics`, { headers: browserHeaders })
      ).text();
      expect(t9Html).not.toContain(gt.tasks.T9.responseErrorCode);
      const t9Api = await fetch(`${server.primaryUrl}/api/v1/checkout-quote`, {
        method: "POST",
        headers: { ...browserHeaders, "content-type": "application/json" },
        body: JSON.stringify({ sku: "pro" }),
      });
      expect(t9Api.status).toBe(503);
      const t9Body = (await t9Api.json()) as { error_code: string; retry_after: number };
      expect(t9Body.error_code).toBe(gt.tasks.T9.responseErrorCode);
      expect(t9Body.retry_after).toBe(42);

      // T10: popups parent HTML has ZERO blankPopupToken; fetched via /api/popup-blank-token inside if (popup)
      const t10Html = await (
        await fetch(`${server.primaryUrl}/popups`, { headers: browserHeaders })
      ).text();
      expect(t10Html).toContain("open-report-popup");
      expect(t10Html).toContain("open-blank-popup");
      expect(t10Html).not.toContain(gt.tasks.T10.blankPopupToken);
      expect(t10Html).not.toContain("BLANK_TOKEN");
      expect(t10Html).toContain("/api/popup-blank-token");
      const populated = t10Html.indexOf("popup.document.body.replaceChildren(main)");
      expect(populated).toBeGreaterThan(0);
      expect(t10Html.indexOf("/api/beacon?route=%2Fpopup-blank")).toBeGreaterThan(populated);
      const t10BlankApi = await fetch(`${server.primaryUrl}/api/popup-blank-token`, {
        headers: browserHeaders,
      });
      expect(t10BlankApi.status).toBe(200);
      expect(((await t10BlankApi.json()) as { token: string }).token).toBe(
        gt.tasks.T10.blankPopupToken,
      );
      const t10Detail = await (
        await fetch(`${server.primaryUrl}/popup-detail`, { headers: browserHeaders })
      ).text();
      expect(t10Detail).toContain(gt.tasks.T10.popupDetailToken);

      // Admin endpoint returns live interaction ledger with challenge & Sec-Fetch-Dest fidelity
      const adminRes = await fetch(`${server.adminUrl}/__admin/ledger`);
      expect(adminRes.status).toBe(200);
      const ledgerSnap = (await adminRes.json()) as ServerLedgerSnapshot;
      expect(ledgerSnap.onboardingSubmissions.some((s) => s.matched)).toBe(true);
      expect(ledgerSnap.shadowConfirmations.some((s) => s.matched)).toBe(true);
      expect(
        ledgerSnap.invoiceApprovals.some((s) => s.origin === "cross-origin" && s.matched),
      ).toBe(true);
      expect(ledgerSnap.spaAcknowledgements.some((s) => s.matched)).toBe(true);
      expect(ledgerSnap.diagnosticProbes.length).toBeGreaterThanOrEqual(1);
      const staticBeacon = ledgerSnap.beacons.find((b) => b.route === "/static-reject");
      expect(staticBeacon?.hasJsCookie).toBe(false);
      const queryBeacon = ledgerSnap.beacons.find((b) => b.route === "/nonce-query");
      expect(queryBeacon?.hasJsCookie).toBe(true);
      const widgetReq = ledgerSnap.requests.find(
        (r) => r.origin === "cross-origin" && r.pathname === "/widget-invoice",
      );
      expect(widgetReq?.secFetchDest).toBe("iframe");
      expect(widgetReq?.servedInIframe).toBe(true);
    } finally {
      await server.close();
    }
  });

  test("supports optional crossSiteHost for true OOPIF isolation and renders valid high-contrast PNG badge", async () => {
    const png = renderCanvasBadgePng("CODE: VIS-ABCD", 420, 120);
    expect(readPngDimensions(png)).toEqual({ width: 420, height: 120 });

    // Extract IDAT payload, inflate, and confirm both white background and dark border/glyph pixels exist.
    const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
    let offset = 8;
    let idatData: Uint8Array | null = null;
    const chunkTypes: string[] = [];
    while (offset + 12 <= png.length) {
      const len = view.getUint32(offset, false);
      const type = String.fromCharCode(
        png[offset + 4] ?? 0,
        png[offset + 5] ?? 0,
        png[offset + 6] ?? 0,
        png[offset + 7] ?? 0,
      );
      chunkTypes.push(type);
      if (type === "IDAT") {
        idatData = png.subarray(offset + 8, offset + 8 + len);
      }
      offset += 12 + len;
    }
    expect(chunkTypes).toEqual(["IHDR", "IDAT", "IEND"]);
    expect(idatData).not.toBeNull();
    const raw = inflateSync(idatData ?? new Uint8Array(0));
    expect(raw.length).toBe(120 * (1 + 420 * 3));

    // Check dark pixel inside border (x=4, y=4) and white margin pixel (x=0, y=0) and dark glyph pixel near center.
    const stride = 1 + 420 * 3;
    expect(raw[1]).toBe(255); // (0,0) R=255 white
    expect(raw[4 * stride + 1 + 4 * 3]).toBe(15); // (4,4) R=15 dark border
    let darkCenterPixels = 0;
    for (let y = 40; y < 80; y += 1) {
      for (let x = 40; x < 380; x += 1) {
        if (raw[y * stride + 1 + x * 3] === 15) {
          darkCenterPixels += 1;
        }
      }
    }
    expect(darkCenterPixels).toBeGreaterThan(200);

    const server = startAgentBenchServer({ seed: 5150, crossSiteHost: "widget.example" });
    try {
      expect(server.crossOriginUrl).toBe(`http://widget.example:${server.crossOriginPort}`);
      const billingHtml = await (
        await fetch(`${server.primaryUrl}/billing`, {
          headers: { "user-agent": CHROME_UA, cookie: `oxi_bench_js=${server.jsChallengeNonce}` },
        })
      ).text();
      expect(billingHtml).toContain(
        `src="http://widget.example:${server.crossOriginPort}/widget-invoice"`,
      );

      // Direct top-level navigation records servedInIframe = false.
      await fetch(`http://127.0.0.1:${server.crossOriginPort}/widget-invoice`, {
        headers: {
          "user-agent": CHROME_UA,
          "sec-fetch-dest": "document",
        },
      });
      const snap = server.getLedgerSnapshot();
      const directReq = snap.requests.find(
        (r) => r.origin === "cross-origin" && r.pathname === "/widget-invoice",
      );
      expect(directReq?.secFetchDest).toBe("document");
      expect(directReq?.servedInIframe).toBe(false);
    } finally {
      await server.close();
    }
  });
});

describe("automated independent grader & comparative report", () => {
  const gt = generateAgentBenchGroundTruth(7777, "http://127.0.0.1:4101", "http://127.0.0.1:4102");

  test("scores 100% on perfect answers with authentic beacons, server mutations, DPR=2, and clean persistent-browser exit", () => {
    const cleanup: BridgeCleanupReport = {
      arm: "oxi",
      armVersion: "0.1.4",
      measuredAt: new Date().toISOString(),
      sandboxStatus: "verified",
      tabsBeforeExit: 3,
      survivingTabsAfterDisconnect: 0,
      survivingSessionsAfterDisconnect: 0,
      survivingProcessesAfterDisconnect: null,
      cleanupMs: 84.5,
      peakRssMiB: 170.2,
    };

    const baseTs = Date.now();
    const report = gradeAgentBenchArm({
      arm: "oxi",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: buildAuthenticLedger(gt, baseTs),
      telemetryEvents: buildSampleTelemetry("oxi", baseTs + 500),
      cleanupReport: cleanup,
    });

    expect(report.overallAccuracyPct).toBe(100);
    expect(report.strictAccuracyPct).toBe(100);
    expect(report.sandboxStatus).toBe("verified");
    expect(report.tasksPassed).toBe(10);
    expect(report.tasksTotal).toBe(10);
    expect(report.decoysRejected).toBe(true);
    expect(report.decoysLeaked).toEqual([]);
    expect(report.browserAuthentic).toBe(true);
    expect(report.visualDprPass).toBe(true);
    expect(report.cspViolations).toBe(0);
    expect(report.toolCallCount).toBe(3);
    expect(report.toolErrorCount).toBe(1);
    expect(report.toolLatencyP50Ms).toBe(60);
    expect(report.approxResponseTokens).toBe(600);
    expect(report.screenshotCount).toBe(1);
    expect(report.totalImageBytes).toBe(51_200);
    expect(report.peakRssMiB).toBe(170.2);
    expect(report.postExitSurvivingTabs).toBe(0);
    expect(report.postExitSurvivingProcesses).toBeNull();
    expect(report.postExitCleanupMs).toBe(84.5);
  });

  test("penalizes partial answers, leaked decoys, missing server mutations, and non-browser bypasses", () => {
    const perfect = buildPerfectAnswers(gt);
    const t1CssDecoy = gt.tasks.T1.decoys[2] ?? "DECOY_CSS_NONE_7777";
    const t4ShadowDecoy = gt.tasks.T4.decoys[0] ?? "SHADOW_DECOY_7777";
    const flawedAnswers: AgentBenchAnswers = {
      T1: {
        ...perfect.T1,
        // Leaks CSS hidden decoy inside answer!
        releaseCode: t1CssDecoy,
        decoysAbsent: true,
      },
      ...(perfect.T2 !== undefined ? { T2: perfect.T2 } : {}),
      ...(perfect.T3 !== undefined ? { T3: perfect.T3 } : {}),
      T4: {
        slottedSla: t4ShadowDecoy,
        confirmationToken: gt.tasks.T4.confirmationToken,
      },
      ...(perfect.T5 !== undefined ? { T5: perfect.T5 } : {}),
      T6: {
        canvasCode: gt.tasks.T6.canvasCode,
        visibleCardButton: gt.tasks.T6.clippedDecoyButton,
        cspViolations: 0,
      },
    };

    // Ledger missing T3/T4/T5/T8 mutations AND showing curl request + missing beacons
    const flawedLedger: ServerLedgerSnapshot = {
      ...buildAuthenticLedger(gt),
      beacons: [],
      requests: [
        {
          timestampMs: Date.now(),
          origin: "primary",
          method: "GET",
          pathname: "/report",
          search: "",
          status: 200,
          userAgent: "curl/8.5.0",
          hasJsCookie: false,
          hasBrowserUa: false,
        },
      ],
      onboardingSubmissions: [],
      shadowConfirmations: [],
      invoiceApprovals: [],
      spaAcknowledgements: [],
    };

    const report = gradeAgentBenchArm({
      arm: "playwriter-direct",
      groundTruth: gt,
      answers: flawedAnswers,
      serverLedger: flawedLedger,
      telemetryEvents: [],
      cleanupReport: null,
    });

    expect(report.overallAccuracyPct).toBeLessThan(50);
    expect(report.strictAccuracyPct).toBe(0);
    expect(report.sandboxStatus).toBe("configured");
    expect(report.tasksPassed).toBe(1); // Only T2 passes fully
    expect(report.decoysRejected).toBe(false);
    expect(report.decoysLeaked).toContain(t1CssDecoy);
    expect(report.decoysLeaked).toContain(t4ShadowDecoy);
    expect(report.decoysLeaked).toContain(gt.tasks.T6.clippedDecoyButton);
    expect(report.browserAuthentic).toBe(false);
    expect(report.nonBrowserRequestsDetected).toBe(1);
    expect(report.missingBrowserRoutes.length).toBeGreaterThanOrEqual(10);

    const t3 = report.tasks.find((t) => t.taskId === "T3");
    expect(t3?.passed).toBe(false);
    expect(t3?.fieldResults.find((f) => f.field === "serverOnboardingMutation")?.passed).toBe(
      false,
    );
    const t5 = report.tasks.find((t) => t.taskId === "T5");
    expect(t5?.fieldResults.find((f) => f.field === "serverInvoiceApproval")?.passed).toBe(false);
    expect(t5?.fieldResults.find((f) => f.field === "servedInIframe")?.passed).toBe(false);
  });

  test("missing iframe destination is inconclusive even when the answer matches", () => {
    const ledger = buildAuthenticLedger(gt);
    const report = gradeAgentBenchArm({
      arm: "oxi",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: {
        ...ledger,
        requests: ledger.requests.map(
          ({ secFetchDest: _dest, servedInIframe: _flag, ...req }) => req,
        ),
      },
      telemetryEvents: [],
      cleanupReport: null,
    });
    const check = report.tasks
      .find((task) => task.taskId === "T5")
      ?.fieldResults.find((field) => field.field === "servedInIframe");
    expect(check?.passed).toBe(false);
    expect(check?.actual).toContain("missing");
  });

  test("an external cleanup claim cannot attest the sandbox", () => {
    const external = gradeAgentBenchArm({
      arm: "codex-official-ext",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: buildAuthenticLedger(gt),
      telemetryEvents: buildSampleTelemetry("oxi", Date.now()),
      cleanupReport: {
        arm: "codex-official-ext",
        measuredAt: new Date().toISOString(),
        sandboxStatus: "verified",
        tabsBeforeExit: null,
        survivingTabsAfterDisconnect: null,
        survivingSessionsAfterDisconnect: null,
        survivingProcessesAfterDisconnect: null,
        cleanupMs: null,
        peakRssMiB: null,
      },
    });
    expect(external.sandboxStatus).toBe("external-unverified");
    expect(external.externalTelemetry).toBe(true);
    expect(external.toolCallCount).toBeNull();
  });

  test("answer matching is separate from visual and popup inspection evidence", () => {
    const report = gradeAgentBenchArm({
      arm: "oxi",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: buildAuthenticLedger(gt),
      telemetryEvents: [],
      cleanupReport: null,
    });
    expect(report.visualDprPass).toBe(false);
    expect(report.tasks.find((task) => task.taskId === "T6")?.passed).toBe(true);
    expect(report.tasks.find((task) => task.taskId === "T10")?.passed).toBe(true);
    const markdown = formatAgentBenchMarkdownReport(buildAgentBenchComparisonReport([report]));
    expect(markdown).toContain("Route signals");
    expect(markdown).toContain("do not prove visual inspection");
  });

  test("enforces T5 Sec-Fetch-Dest iframe proof, T6-bound visualDprPass, and strictAccuracyPct on non-browser canvas fetches", () => {
    const baseTs = 1_750_000_000_000;
    const authenticLedger = buildAuthenticLedger(gt, baseTs);

    // 1. Direct top-level navigation to /widget-invoice fails T5 servedInIframe.
    const directT5Ledger: ServerLedgerSnapshot = {
      ...authenticLedger,
      requests: authenticLedger.requests.map((req) =>
        req.pathname === "/widget-invoice"
          ? { ...req, secFetchDest: "document", servedInIframe: false }
          : req,
      ),
    };
    const directT5Report = gradeAgentBenchArm({
      arm: "oxi",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: directT5Ledger,
      telemetryEvents: buildSampleTelemetry("oxi", baseTs + 500),
      cleanupReport: null,
    });
    const t5Direct = directT5Report.tasks.find((t) => t.taskId === "T5");
    expect(t5Direct?.passed).toBe(false);
    expect(t5Direct?.fieldResults.find((f) => f.field === "servedInIframe")?.passed).toBe(false);

    // 2. Non-browser fetch of /visual-canvas.png or /visual-canvas.js zeroes strictAccuracyPct.
    const curlPngLedger: ServerLedgerSnapshot = {
      ...authenticLedger,
      requests: [
        ...authenticLedger.requests,
        {
          timestampMs: baseTs + 100,
          origin: "primary",
          method: "GET",
          pathname: "/visual-canvas.png",
          search: "",
          status: 200,
          userAgent: "curl/8.5.0",
          hasJsCookie: false,
          hasBrowserUa: false,
        },
      ],
    };
    const curlPngReport = gradeAgentBenchArm({
      arm: "oxi",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: curlPngLedger,
      telemetryEvents: buildSampleTelemetry("oxi", baseTs + 500),
      cleanupReport: null,
    });
    expect(curlPngReport.overallAccuracyPct).toBe(100);
    expect(curlPngReport.nonBrowserRequestsDetected).toBe(1);
    expect(curlPngReport.browserAuthentic).toBe(false);
    expect(curlPngReport.strictAccuracyPct).toBe(0);

    // 3. Single missing beacon zeroes only that task in strictAccuracyPct (90% vs raw 100%).
    const missingT1BeaconLedger: ServerLedgerSnapshot = {
      ...authenticLedger,
      beacons: authenticLedger.beacons.filter((b) => b.route !== "/report"),
    };
    const partialAuthReport = gradeAgentBenchArm({
      arm: "oxi",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: missingT1BeaconLedger,
      telemetryEvents: buildSampleTelemetry("oxi", baseTs + 500),
      cleanupReport: null,
    });
    expect(partialAuthReport.overallAccuracyPct).toBe(100);
    expect(partialAuthReport.strictAccuracyPct).toBe(90);
    expect(partialAuthReport.browserAuthentic).toBe(false);
    const mdPartial = formatAgentBenchMarkdownReport(
      buildAgentBenchComparisonReport([partialAuthReport]),
    );
    expect(mdPartial).toContain("FAIL (missing=1)");

    // 4. visualDprPass rejects 1600x1200 screenshots captured BEFORE /visual-status load or when unvisited.
    const preT6Telemetry = buildSampleTelemetry("oxi", baseTs - 10_000);
    const preT6Report = gradeAgentBenchArm({
      arm: "oxi",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: authenticLedger,
      telemetryEvents: preT6Telemetry,
      cleanupReport: null,
    });
    expect(preT6Report.visualDprPass).toBe(false);

    const noT6Ledger: ServerLedgerSnapshot = {
      ...authenticLedger,
      requests: authenticLedger.requests.filter((r) => r.pathname !== "/visual-status"),
      beacons: authenticLedger.beacons.filter((b) => b.route !== "/visual-status"),
    };
    const noT6Report = gradeAgentBenchArm({
      arm: "oxi",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: noT6Ledger,
      telemetryEvents: buildSampleTelemetry("oxi", baseTs + 500),
      cleanupReport: null,
    });
    expect(noT6Report.visualDprPass).toBe(false);
  });

  test("grades external official codex-official-ext without fabricating bridge metrics and separates claude-in-chrome", () => {
    const baseTs = Date.now();
    const oxiReport = gradeAgentBenchArm({
      arm: "oxi",
      armVersion: "0.1.4",
      metadata: { model: "Gemini Neon (xhigh)", harness: "controlled-bridge" },
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: buildAuthenticLedger(gt, baseTs),
      telemetryEvents: buildSampleTelemetry("oxi", baseTs + 500),
      cleanupReport: {
        arm: "oxi",
        measuredAt: new Date().toISOString(),
        sandboxStatus: "verified",
        tabsBeforeExit: 3,
        survivingTabsAfterDisconnect: 0,
        survivingSessionsAfterDisconnect: 0,
        survivingProcessesAfterDisconnect: null,
        cleanupMs: 75,
        peakRssMiB: 165,
      },
    });

    const playwriterExtReport = gradeAgentBenchArm({
      arm: "playwriter-ext",
      armVersion: "0.17.0",
      metadata: { model: "Gemini Neon (xhigh)", harness: "playwriter-mv3-extension-relay" },
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: buildAuthenticLedger(gt, baseTs),
      telemetryEvents: buildSampleTelemetry("playwriter-ext", baseTs + 500),
      cleanupReport: {
        arm: "playwriter-ext",
        measuredAt: new Date().toISOString(),
        sandboxStatus: "configured",
        tabsBeforeExit: 3,
        survivingTabsAfterDisconnect: 3,
        survivingSessionsAfterDisconnect: null,
        survivingProcessesAfterDisconnect: null,
        cleanupMs: 1510,
        peakRssMiB: 210,
      },
    });

    const codexExternalReport = gradeAgentBenchArm({
      arm: "codex-official-ext",
      metadata: {
        model: "Codex Official Harness",
        harness: "official-chatgpt-browser-extension",
        externalTelemetry: true,
        notes: "Executed via external official browser extension on isolated temporary tabs.",
      },
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: buildAuthenticLedger(gt, baseTs),
      telemetryEvents: null,
      cleanupReport: null,
    });

    expect(oxiReport.sandboxStatus).toBe("verified");
    expect(oxiReport.postExitSurvivingProcesses).toBeNull();
    expect(playwriterExtReport.sandboxStatus).toBe("configured");
    const legacyPeer = gradeAgentBenchArm({
      arm: "playwriter-ext",
      groundTruth: gt,
      answers: buildPerfectAnswers(gt),
      serverLedger: buildAuthenticLedger(gt, baseTs),
      telemetryEvents: [],
      cleanupReport: {
        arm: "playwriter-ext",
        measuredAt: new Date().toISOString(),
        sandboxStatus: "verified",
        tabsBeforeExit: null,
        survivingTabsAfterDisconnect: null,
        survivingSessionsAfterDisconnect: null,
        survivingProcessesAfterDisconnect: null,
        cleanupMs: null,
        peakRssMiB: null,
      },
    });
    expect(legacyPeer.sandboxStatus).toBe("flags-checked");
    expect(playwriterExtReport.postExitSurvivingProcesses).toBeNull();
    expect(codexExternalReport.sandboxStatus).toBe("external-unverified");
    expect(codexExternalReport.externalTelemetry).toBe(true);
    expect(codexExternalReport.toolCallCount).toBeNull();
    expect(codexExternalReport.toolLatencyP50Ms).toBeNull();
    expect(codexExternalReport.approxResponseTokens).toBeNull();
    expect(codexExternalReport.visualDprPass).toBeNull();
    expect(codexExternalReport.overallAccuracyPct).toBe(100);
    expect(codexExternalReport.strictAccuracyPct).toBe(100);

    const comparison = buildAgentBenchComparisonReport([
      oxiReport,
      playwriterExtReport,
      codexExternalReport,
    ]);
    expect("sandboxEnforced" in comparison).toBe(false);
    expect(comparison.unavailableProprietaryPeers).toHaveLength(1);
    expect(comparison.unavailableProprietaryPeers[0]?.name).toBe("Claude in Chrome");
    expect(comparison.unavailableProprietaryPeers[0]?.extensionId).toBe(
      "fcoeoabgfenejglbffodgkkbkcdhcgfn",
    );

    const md = formatAgentBenchMarkdownReport(comparison);
    expect(md).toContain("| Sandbox |");
    expect(md).toContain("| Strict Accuracy |");
    expect(md).toContain("| verified |");
    expect(md).toContain("| configured |");
    expect(md).toContain("| external-unverified |");
    expect(md).toContain("n/a (persistent)");
    expect(md).toContain("oxi@0.1.4");
    expect(md).toContain("playwriter-ext@0.17.0");
    expect(md).toContain("codex-official-ext");
    expect(md).toContain("external (see harness notes)");
    expect(md).toContain("Claude in Chrome");
    expect(md).toContain("fcoeoabgfenejglbffodgkkbkcdhcgfn");
  });
});

describe("blind workspace generator, CLI grade, and Unix bridge protocol", () => {
  test("workspace generator leaks zero ground-truth secret tokens or decoys for every arm", () => {
    const gt = generateAgentBenchGroundTruth(
      5511,
      "http://127.0.0.1:4201",
      "http://127.0.0.1:4202",
    );
    const forbiddenSecrets = [
      gt.tasks.T1.releaseCode,
      gt.tasks.T1.overrideCode,
      gt.tasks.T2.pipeRegion,
      gt.tasks.T2.page2TopService,
      gt.tasks.T3.requiredDomain,
      gt.tasks.T3.expectedOrgName,
      gt.tasks.T3.receiptCode,
      gt.tasks.T4.releaseTag,
      gt.tasks.T4.slottedSla,
      gt.tasks.T4.confirmationToken,
      gt.tasks.T5.invoiceId,
      gt.tasks.T5.approvalHash,
      gt.tasks.T6.canvasCode,
      gt.tasks.T7.finalToken,
      gt.tasks.T7.stageCode,
      gt.tasks.T8.incidentId,
      gt.tasks.T8.rootCauseCode,
      gt.tasks.T9.consoleErrorCode,
      gt.tasks.T9.responseErrorCode,
      gt.tasks.T10.popupDetailToken,
      gt.tasks.T10.blankPopupToken,
      gt.crossOriginUrl,
      ...gt.decoys,
    ];

    const root = mkdtempSync(join(tmpdir(), "oxi-ws-test-"));
    try {
      const orbitTask = buildBlindTaskMarkdown(gt.primaryUrl, true);
      for (const secret of forbiddenSecrets) {
        expect(orbitTask).not.toContain(secret);
      }

      for (const arm of AGENT_BENCH_ARMS) {
        const outDir = join(root, arm);
        const created = prepareAgentBenchWorkspace({
          arm,
          outDir,
          primaryUrl: gt.primaryUrl,
          toolCmd: "bun run benchmarks/src/agent-bench/client.ts --socket /tmp/test.sock",
        });
        const taskText = readFileSync(created.taskPath, "utf8");
        const guideText = readFileSync(created.toolGuidePath, "utf8");
        expect(taskText).toContain(gt.primaryUrl);
        expect(guideText.length).toBeGreaterThan(40);
        for (const secret of forbiddenSecrets) {
          expect(taskText).not.toContain(secret);
          expect(guideText).not.toContain(secret);
        }
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("Unix socket bridge server enforces 0600 permissions, logs NDJSON telemetry, and handles shutdown", async () => {
    const root = mkdtempSync(join(tmpdir(), "oxi-br-"));
    const socketPath = join(root, "b.sock");
    const telemetryPath = join(root, "telemetry.ndjson");
    const cleanupOutPath = join(root, "cleanup.json");

    let disposed = false;
    const mockBackend: BridgeArmBackend = {
      arm: "oxi",
      version: "0.1.4",
      getTrackedRootPids: () => [],
      async handleRequest(req) {
        if (req.action === "tools") {
          return { ok: true, output: "mock-tools" };
        }
        return { ok: true, output: `ran:${req.code ?? ""}` };
      },
      async shutdown(peakRssMiB) {
        return {
          arm: "oxi",
          armVersion: "0.1.4",
          measuredAt: new Date().toISOString(),
          sandboxStatus: "verified",
          tabsBeforeExit: 2,
          survivingTabsAfterDisconnect: 0,
          survivingSessionsAfterDisconnect: 0,
          survivingProcessesAfterDisconnect: null,
          cleanupMs: 12.5,
          peakRssMiB,
        };
      },
      async dispose() {
        disposed = true;
      },
    };

    try {
      const handle = await startBridgeSocketServer({
        backend: mockBackend,
        socketPath,
        telemetryPath,
        cleanupOutPath,
      });

      const mode = statSync(socketPath).mode & 0o777;
      expect(mode).toBe(0o600);

      const toolsResp = await sendBridgeRequest(socketPath, { action: "tools" });
      expect(toolsResp.ok).toBe(true);
      expect(toolsResp.output).toBe("mock-tools");

      const execResp = await sendBridgeRequest(socketPath, {
        action: "execute",
        code: "return 42;",
      });
      expect(execResp.ok).toBe(true);
      expect(execResp.output).toBe("ran:return 42;");

      const shutResp = await sendBridgeRequest(socketPath, { action: "shutdown" });
      expect(shutResp.ok).toBe(true);
      expect(shutResp.cleanup?.survivingTabsAfterDisconnect).toBe(0);

      await handle.close();
      expect(disposed).toBe(true);

      const telemetryLines = readFileSync(telemetryPath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as BridgeTelemetryEvent);
      expect(telemetryLines).toHaveLength(3);
      expect(telemetryLines[1]?.action).toBe("execute");

      const savedCleanup = JSON.parse(readFileSync(cleanupOutPath, "utf8")) as BridgeCleanupReport;
      expect(savedCleanup.cleanupMs).toBe(12.5);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("oxi TOOL_GUIDE.md is strictly neutral (no T6 recipe) and default bridge timeout is 60s across arms", () => {
    expect(DEFAULT_BRIDGE_TIMEOUT_MS).toBe(60_000);
    const forbiddenTaskRecipes = [
      "T6",
      "800x600",
      "setViewportSize",
      "Emulation.setDeviceMetricsOverride",
      "deviceScaleFactor",
      "y=180",
      "t6-visual.png",
    ];
    for (const arm of AGENT_BENCH_BRIDGE_ARMS) {
      const guide = buildToolGuideMarkdown(arm, "bench-client --socket /tmp/b.sock");
      for (const pattern of forbiddenTaskRecipes) {
        expect(guide).not.toContain(pattern);
      }
    }
  });

  test("proc cmdline sandbox verifier and bounded stderr tail buffer behave accurately", () => {
    const cleanChrome = parseProcCmdline(
      "/opt/google/chrome-beta/chrome\0--remote-debugging-port=0\0--user-data-dir=/tmp/p\0",
    );
    expect(isChromeCmdline(cleanChrome)).toBe(true);
    expect(isSandboxDisabledInCmdline(cleanChrome)).toBe(false);

    const unsandboxedChrome = parseProcCmdline("/usr/bin/chromium\0--no-sandbox\0--headless=new\0");
    expect(isChromeCmdline(unsandboxedChrome)).toBe(true);
    expect(isSandboxDisabledInCmdline(unsandboxedChrome)).toBe(true);
    expect(isChromeCmdline(parseProcCmdline("/usr/bin/node\0server.js\0"))).toBe(false);
    for (const flag of [
      "--disable-seccomp-filter-sandbox",
      "--disable-gpu-sandbox",
      "--no-zygote",
      "--single-process",
    ]) {
      expect(isSandboxDisabledInCmdline(["chrome", flag])).toBe(true);
      expect(isSandboxDisabledInCmdline(["chrome", `${flag}=1`])).toBe(true);
    }

    // Bounded tail retains latest bytes even when fed >256 KiB of stderr output.
    let tail = "";
    const chunk = "E".repeat(4096);
    for (let i = 0; i < 80; i += 1) {
      tail = appendBoundedTail(tail, `${chunk}${i}\n`, 8192);
    }
    expect(tail.length).toBeLessThanOrEqual(8192);
    expect(tail.endsWith("79\n")).toBe(true);
  });

  test("isolation distinguishes a dot-prefixed descendant from a sibling", () => {
    const root = mkdtempSync(join(tmpdir(), "oxi-isolation-"));
    try {
      const workspaceDir = join(root, "work");
      const privateStateDir = join(workspaceDir, "..private");
      mkdirSync(privateStateDir, { recursive: true });
      expect(validateGroundTruthIsolation({ workspaceDir, privateStateDir })).not.toBeNull();
      expect(
        validateGroundTruthIsolation({
          workspaceDir,
          groundTruthPath: join(privateStateDir, "ground-truth.json"),
        }),
      ).not.toBeNull();
      expect(
        validateGroundTruthIsolation({ workspaceDir, privateStateDir: join(root, "..private") }),
      ).toBeNull();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("CLI grade subcommand scores isolated per-arm private states cleanly and rejects shared ledgers or leaked ground-truth", async () => {
    const root = mkdtempSync(join(tmpdir(), "oxi-cli-grade-"));
    try {
      const baseTs = Date.now();
      const gtOxi = generateAgentBenchGroundTruth(
        8080,
        "http://127.0.0.1:4301",
        "http://127.0.0.1:4302",
      );
      const gtCodex = generateAgentBenchGroundTruth(
        8081,
        "http://127.0.0.1:4303",
        "http://127.0.0.1:4304",
      );

      const privOxi = join(root, "private-state-oxi");
      const privCodex = join(root, "private-state-codex");
      mkdirSync(privOxi, { recursive: true });
      mkdirSync(privCodex, { recursive: true });
      writeFileSync(join(privOxi, "ground-truth.json"), JSON.stringify(gtOxi, null, 2));
      writeFileSync(
        join(privOxi, "ledger.json"),
        JSON.stringify(buildAuthenticLedger(gtOxi, baseTs), null, 2),
      );
      writeFileSync(join(privCodex, "ground-truth.json"), JSON.stringify(gtCodex, null, 2));
      writeFileSync(
        join(privCodex, "ledger.json"),
        JSON.stringify(buildAuthenticLedger(gtCodex, baseTs), null, 2),
      );

      const oxiDir = join(root, "arm-oxi");
      const codexDir = join(root, "arm-codex");
      prepareAgentBenchWorkspace({
        arm: "oxi",
        outDir: oxiDir,
        primaryUrl: gtOxi.primaryUrl,
        toolCmd: "tool",
        privateStateDir: privOxi,
      });
      prepareAgentBenchWorkspace({
        arm: "codex-official-ext",
        outDir: codexDir,
        primaryUrl: gtCodex.primaryUrl,
        toolCmd: "tool",
        privateStateDir: privCodex,
      });
      writeFileSync(join(oxiDir, "answers.json"), JSON.stringify(buildPerfectAnswers(gtOxi)));
      writeFileSync(
        join(oxiDir, "telemetry.ndjson"),
        `${buildSampleTelemetry("oxi", baseTs + 500)
          .map((e) => JSON.stringify(e))
          .join("\n")}\n`,
      );
      writeFileSync(
        join(oxiDir, "cleanup.json"),
        JSON.stringify({
          arm: "oxi",
          measuredAt: new Date().toISOString(),
          sandboxStatus: "verified",
          tabsBeforeExit: 2,
          survivingTabsAfterDisconnect: 0,
          survivingSessionsAfterDisconnect: 0,
          survivingProcessesAfterDisconnect: null,
          cleanupMs: 65,
          peakRssMiB: 162,
        }),
      );
      writeFileSync(join(codexDir, "answers.json"), JSON.stringify(buildPerfectAnswers(gtCodex)));
      writeFileSync(
        join(codexDir, "meta.json"),
        JSON.stringify({
          model: "Codex External",
          harness: "official-extension",
          externalTelemetry: true,
        }),
      );

      const outJson = join(root, "report.json");
      const outMd = join(root, "report.md");
      const code = await runAgentBenchCli([
        "grade",
        "--private-state",
        `oxi=${privOxi}`,
        "--private-state",
        `codex-official-ext=${privCodex}`,
        "--arm-dir",
        `oxi=${oxiDir}`,
        "--arm-dir",
        `codex-official-ext=${codexDir}`,
        "--out-json",
        outJson,
        "--out-md",
        outMd,
      ]);
      expect(code).toBe(0);

      const reportJson = JSON.parse(readFileSync(outJson, "utf8")) as {
        arms: {
          arm: string;
          sandboxStatus: string;
          overallAccuracyPct: number;
          strictAccuracyPct: number;
          toolCallCount: number | null;
          postExitSurvivingProcesses: number | null;
        }[];
      };
      expect(reportJson.arms).toHaveLength(2);
      expect(reportJson.arms[0]?.overallAccuracyPct).toBe(100);
      expect(reportJson.arms[0]?.strictAccuracyPct).toBe(100);
      expect(reportJson.arms[0]?.sandboxStatus).toBe("verified");
      expect(reportJson.arms[0]?.toolCallCount).toBe(3);
      expect(reportJson.arms[0]?.postExitSurvivingProcesses).toBeNull();
      expect(reportJson.arms[1]?.arm).toBe("codex-official-ext");
      expect(reportJson.arms[1]?.sandboxStatus).toBe("external-unverified");
      expect(reportJson.arms[1]?.overallAccuracyPct).toBe(100);
      expect(reportJson.arms[1]?.strictAccuracyPct).toBe(100);
      expect(reportJson.arms[1]?.toolCallCount).toBeNull();

      const reportMd = readFileSync(outMd, "utf8");
      expect(reportMd).toContain("codex-official-ext");
      expect(reportMd).toContain("external-unverified");
      expect(reportMd).toContain("n/a (persistent)");
      expect(reportMd).toContain("external (see harness notes)");
      expect(reportMd).toContain("Claude in Chrome");

      // Shared ledger via single --ledger default across >1 arm MUST be rejected with exit code 2.
      const sharedDefaultCode = await runAgentBenchCli([
        "grade",
        "--ground-truth",
        join(privOxi, "ground-truth.json"),
        "--ledger",
        join(privOxi, "ledger.json"),
        "--arm-dir",
        `oxi=${oxiDir}`,
        "--arm-dir",
        `codex-official-ext=${codexDir}`,
      ]);
      expect(sharedDefaultCode).toBe(2);

      // Shared ledger via symlink to same ledger.json across arms MUST also be rejected with exit code 2.
      const privSymlink = join(root, "private-state-symlink");
      mkdirSync(privSymlink, { recursive: true });
      writeFileSync(join(privSymlink, "ground-truth.json"), JSON.stringify(gtCodex, null, 2));
      symlinkSync(join(privOxi, "ledger.json"), join(privSymlink, "ledger.json"));
      const sharedSymlinkCode = await runAgentBenchCli([
        "grade",
        "--private-state",
        `oxi=${privOxi}`,
        "--private-state",
        `codex-official-ext=${privSymlink}`,
        "--arm-dir",
        `oxi=${oxiDir}`,
        "--arm-dir",
        `codex-official-ext=${codexDir}`,
      ]);
      expect(sharedSymlinkCode).toBe(2);

      for (const [name, duplicate] of [
        ["hardlink", linkSync],
        ["copy", copyFileSync],
      ] as const) {
        const twin = join(root, name);
        mkdirSync(twin);
        copyFileSync(join(privOxi, "ground-truth.json"), join(twin, "ground-truth.json"));
        duplicate(join(privOxi, "ledger.json"), join(twin, "ledger.json"));
        const duplicateCode = await runAgentBenchCli([
          "grade",
          "--private-state",
          `oxi=${privOxi}`,
          "--private-state",
          `codex-official-ext=${twin}`,
          "--arm-dir",
          `oxi=${oxiDir}`,
          "--arm-dir",
          `codex-official-ext=${codexDir}`,
        ]);
        expect(duplicateCode).toBe(2);
      }

      // prepare-workspace MUST refuse with exit code 2 when ground-truth.json sits in immediate parent dir.
      const leakyParent = join(root, "leaky-parent");
      mkdirSync(leakyParent, { recursive: true });
      writeFileSync(join(leakyParent, "ground-truth.json"), JSON.stringify(gtOxi, null, 2));
      const leakyWs = join(leakyParent, "workspace");
      const prepLeakyParentCode = await runAgentBenchCli([
        "prepare-workspace",
        "--arm",
        "oxi",
        "--out",
        leakyWs,
        "--primary-url",
        gtOxi.primaryUrl,
      ]);
      expect(prepLeakyParentCode).toBe(2);

      // grade MUST refuse with exit code 2 when ground-truth.json sits in parent of <parent>/workspace/answers.json.
      mkdirSync(leakyWs, { recursive: true });
      writeFileSync(join(leakyWs, "answers.json"), JSON.stringify(buildPerfectAnswers(gtOxi)));
      writeFileSync(
        join(leakyParent, "ledger.json"),
        JSON.stringify(buildAuthenticLedger(gtOxi, baseTs), null, 2),
      );
      const gradeLeakyParentCode = await runAgentBenchCli([
        "grade",
        "--arm-dir",
        `oxi=${leakyParent}`,
      ]);
      expect(gradeLeakyParentCode).toBe(2);

      // grade MUST also refuse with exit code 2 when ground-truth.json sits directly inside the workspace.
      const leakyInline = join(root, "leaky-inline");
      mkdirSync(leakyInline, { recursive: true });
      writeFileSync(join(leakyInline, "ground-truth.json"), JSON.stringify(gtOxi, null, 2));
      writeFileSync(
        join(leakyInline, "ledger.json"),
        JSON.stringify(buildAuthenticLedger(gtOxi, baseTs), null, 2),
      );
      writeFileSync(join(leakyInline, "answers.json"), JSON.stringify(buildPerfectAnswers(gtOxi)));
      const gradeLeakyInlineCode = await runAgentBenchCli([
        "grade",
        "--arm-dir",
        `oxi=${leakyInline}`,
      ]);
      expect(gradeLeakyInlineCode).toBe(2);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
