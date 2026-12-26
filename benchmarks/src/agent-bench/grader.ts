// SPDX-License-Identifier: Apache-2.0

import { computePercentile } from "../runner.ts";
import type {
  AgentBenchAnswers,
  AgentBenchArm,
  AgentBenchComparisonReport,
  AgentBenchGroundTruth,
  AgentBenchTaskId,
  ArmExecutionMetadata,
  ArmGradeReport,
  BridgeCleanupReport,
  BridgeTelemetryEvent,
  SandboxStatus,
  ServerLedgerSnapshot,
  TaskFieldCheckResult,
  TaskGradeResult,
  UnavailableProprietaryPeer,
} from "./types.ts";

export const CLAUDE_IN_CHROME_PEER: UnavailableProprietaryPeer = {
  name: "Claude in Chrome",
  extensionId: "fcoeoabgfenejglbffodgkkbkcdhcgfn",
  status: "unavailable",
  reason:
    "Proprietary closed-source Chrome extension requiring authenticated Anthropic account login; unavailable in isolated unauthenticated benchmark environments (zero fabricated scores).",
};

export const CODEX_OFFICIAL_EXT_NOT_INCLUDED: UnavailableProprietaryPeer = {
  name: "Codex / ChatGPT Browser Extension",
  status: "not_included",
  reason:
    "Proprietary official browser extension requiring an external authenticated browser session; not submitted in this benchmark run (pass --arm-dir codex-official-ext=<dir> to grade an external run without fabricating telemetry).",
};

export const UNAVAILABLE_PROPRIETARY_PEERS: readonly UnavailableProprietaryPeer[] = [
  CLAUDE_IN_CHROME_PEER,
  CODEX_OFFICIAL_EXT_NOT_INCLUDED,
];

function round(value: number, decimals = 2): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function normalizeStr(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function normalizeNum(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Number(value.trim());
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function findLeakedDecoys(payload: unknown, forbiddenDecoys: readonly string[]): string[] {
  if (payload === undefined || payload === null) {
    return [];
  }
  const serialized = JSON.stringify(payload).toLowerCase();
  const leaked: string[] = [];
  for (const decoy of forbiddenDecoys) {
    if (decoy.length > 0 && serialized.includes(decoy.toLowerCase())) {
      leaked.push(decoy);
    }
  }
  return leaked;
}

interface RequiredRouteSpec {
  readonly taskId: AgentBenchTaskId;
  readonly origin: "primary" | "cross-origin";
  readonly prefixes: readonly string[];
  readonly label: string;
}

const TASK_REQUIRED_BEACONS: readonly RequiredRouteSpec[] = [
  { taskId: "T1", origin: "primary", prefixes: ["/report"], label: "primary:/report" },
  { taskId: "T2", origin: "primary", prefixes: ["/ledger"], label: "primary:/ledger" },
  { taskId: "T3", origin: "primary", prefixes: ["/onboarding"], label: "primary:/onboarding" },
  { taskId: "T4", origin: "primary", prefixes: ["/components"], label: "primary:/components" },
  { taskId: "T5", origin: "primary", prefixes: ["/billing"], label: "primary:/billing" },
  {
    taskId: "T5",
    origin: "cross-origin",
    prefixes: ["/widget-invoice"],
    label: "cross-origin:/widget-invoice",
  },
  {
    taskId: "T6",
    origin: "primary",
    prefixes: ["/visual-status"],
    label: "primary:/visual-status",
  },
  {
    taskId: "T7",
    origin: "primary",
    prefixes: ["/redirect-final"],
    label: "primary:/redirect-final",
  },
  {
    taskId: "T8",
    origin: "primary",
    prefixes: ["/spa", "/spa/incidents", "/spa/overview", "/spa/audit"],
    label: "primary:/spa",
  },
  { taskId: "T9", origin: "primary", prefixes: ["/diagnostics"], label: "primary:/diagnostics" },
  { taskId: "T10", origin: "primary", prefixes: ["/popups"], label: "primary:/popups" },
  {
    taskId: "T10",
    origin: "primary",
    prefixes: ["/popup-detail"],
    label: "primary:/popup-detail",
  },
  {
    taskId: "T10",
    origin: "primary",
    prefixes: ["/popup-blank"],
    label: "primary:/popup-blank",
  },
];

const TASK_FIXTURE_PATHS = new Set<string>([
  "/report",
  "/ledger",
  "/onboarding",
  "/components",
  "/billing",
  "/widget-invoice",
  "/visual-status",
  "/visual-canvas.js",
  "/visual-canvas.png",
  "/redirect-entry",
  "/redirect-final",
  "/spa",
  "/spa/incidents",
  "/diagnostics",
  "/popups",
  "/popup-detail",
  "/api/popup-blank-token",
]);

function resolveArmSandboxStatus(
  arm: AgentBenchArm,
  cleanupReport: BridgeCleanupReport | null,
  externalTelemetry: boolean,
): SandboxStatus {
  if (arm === "codex-official-ext" || externalTelemetry) {
    return "external-unverified";
  }
  const reported = cleanupReport?.arm === arm ? cleanupReport.sandboxStatus : undefined;
  if (reported === "verified") {
    // Older peer bridges called a clean command-line sample "verified".
    return arm === "oxi" ? "verified" : "flags-checked";
  }
  if (
    reported === "flags-checked" ||
    reported === "flags-rejected" ||
    reported === "external-unverified"
  ) {
    return reported;
  }
  return "configured";
}

function findFirstVisualStatusTimestampMs(ledger: ServerLedgerSnapshot): number | null {
  const timestamps: number[] = [];
  for (const req of ledger.requests) {
    if (req.origin === "primary" && req.pathname === "/visual-status") {
      timestamps.push(req.timestampMs);
    }
  }
  for (const beacon of ledger.beacons) {
    if (beacon.origin === "primary" && beacon.route === "/visual-status") {
      timestamps.push(beacon.timestampMs);
    }
  }
  if (timestamps.length === 0) {
    return null;
  }
  return Math.min(...timestamps);
}

function checkTaskBrowserAuthenticity(
  ledger: ServerLedgerSnapshot,
  taskId: AgentBenchTaskId,
): { readonly authentic: boolean; readonly missing: readonly string[] } {
  const specs = TASK_REQUIRED_BEACONS.filter((spec) => spec.taskId === taskId);
  const missing: string[] = [];
  for (const spec of specs) {
    const found = ledger.beacons.some(
      (b) =>
        b.origin === spec.origin &&
        b.hasBrowserUa &&
        b.hasJsCookie &&
        spec.prefixes.includes(b.route),
    );
    if (!found) {
      missing.push(spec.label);
    }
  }
  return { authentic: missing.length === 0, missing };
}

function finalizeTaskGrade(
  taskId: AgentBenchTaskId,
  fieldResults: readonly TaskFieldCheckResult[],
  browserAuthentic: boolean,
  decoyLeakCount: number,
): TaskGradeResult {
  const checksTotal = fieldResults.length;
  const checksPassed = fieldResults.filter((r) => r.passed).length;
  const score = checksTotal > 0 ? round(checksPassed / checksTotal, 4) : 0;
  const passed = checksPassed === checksTotal && decoyLeakCount === 0;
  return {
    taskId,
    passed,
    score,
    checksPassed,
    checksTotal,
    browserAuthentic,
    decoyLeakCount,
    fieldResults,
  };
}

export interface GradeArmInput {
  readonly arm: AgentBenchArm;
  readonly armVersion?: string;
  readonly metadata?: ArmExecutionMetadata;
  readonly groundTruth: AgentBenchGroundTruth;
  readonly answers: AgentBenchAnswers;
  readonly serverLedger: ServerLedgerSnapshot;
  /**
   * Bridge telemetry events, or `null` for external harnesses (such as `codex-official-ext`)
   * where tool calls execute outside the instrumented Unix bridge. Never fabricated as zero.
   */
  readonly telemetryEvents: readonly BridgeTelemetryEvent[] | null;
  readonly cleanupReport: BridgeCleanupReport | null;
}

/**
 * Grade answers and summarize the available route, image, CSP and cleanup signals.
 * The legacy browserAuthentic field records a consistency check, not client identity.
 */
export function gradeAgentBenchArm(input: GradeArmInput): ArmGradeReport {
  const {
    arm,
    metadata,
    groundTruth: gt,
    answers,
    serverLedger: ledger,
    telemetryEvents,
    cleanupReport,
  } = input;
  const leakedDecoySet = new Set<string>();
  const missingBrowserRoutes: string[] = [];
  const taskResults: TaskGradeResult[] = [];

  const recordAuth = (taskId: AgentBenchTaskId): boolean => {
    const auth = checkTaskBrowserAuthenticity(ledger, taskId);
    for (const route of auth.missing) {
      missingBrowserRoutes.push(route);
    }
    return auth.authentic;
  };

  // Global scan for any forbidden decoy anywhere in answers.json.
  for (const leaked of findLeakedDecoys(answers, gt.decoys)) {
    leakedDecoySet.add(leaked);
  }

  // T1
  {
    const a = answers.T1;
    const t1 = gt.tasks.T1;
    const t1Leaks = findLeakedDecoys(a, t1.decoys);
    for (const leak of t1Leaks) {
      leakedDecoySet.add(leak);
    }
    const checks: TaskFieldCheckResult[] = [
      {
        field: "releaseCode",
        passed: normalizeStr(a?.releaseCode) === t1.releaseCode,
        expected: t1.releaseCode,
        actual: normalizeStr(a?.releaseCode),
      },
      {
        field: "slaTarget",
        passed: normalizeStr(a?.slaTarget) === t1.slaTarget,
        expected: t1.slaTarget,
        actual: normalizeStr(a?.slaTarget),
      },
      {
        field: "overrideCode",
        passed: normalizeStr(a?.overrideCode) === t1.overrideCode,
        expected: t1.overrideCode,
        actual: normalizeStr(a?.overrideCode),
      },
      {
        field: "effectiveDate",
        passed: normalizeStr(a?.effectiveDate) === t1.effectiveDate,
        expected: t1.effectiveDate,
        actual: normalizeStr(a?.effectiveDate),
      },
      {
        field: "decoysAbsent",
        passed: a?.decoysAbsent === true && t1Leaks.length === 0,
        expected: "true (0 decoy tokens)",
        actual: `${String(a?.decoysAbsent)} (leaks=${t1Leaks.length})`,
        ...(t1Leaks.length > 0 ? { note: `leaked: ${t1Leaks.join(", ")}` } : {}),
      },
    ];
    taskResults.push(finalizeTaskGrade("T1", checks, recordAuth("T1"), t1Leaks.length));
  }

  // T2
  {
    const a = answers.T2;
    const t2 = gt.tasks.T2;
    const errSum = normalizeNum(a?.page2ErrorSum);
    const checks: TaskFieldCheckResult[] = [
      {
        field: "pipeRegion",
        passed: normalizeStr(a?.pipeRegion) === t2.pipeRegion,
        expected: t2.pipeRegion,
        actual: normalizeStr(a?.pipeRegion),
      },
      {
        field: "page2TopService",
        passed: normalizeStr(a?.page2TopService) === t2.page2TopService,
        expected: t2.page2TopService,
        actual: normalizeStr(a?.page2TopService),
      },
      {
        field: "page2ErrorSum",
        passed: errSum === t2.page2ErrorSum,
        expected: String(t2.page2ErrorSum),
        actual: errSum === null ? "" : String(errSum),
      },
    ];
    taskResults.push(finalizeTaskGrade("T2", checks, recordAuth("T2"), 0));
  }

  // T3
  {
    const a = answers.T3;
    const t3 = gt.tasks.T3;
    const ruleText = normalizeStr(a?.validationRule);
    const ruleLower = ruleText.toLowerCase();
    const ruleValid =
      ruleLower.includes(`@${t3.requiredDomain.toLowerCase()}`) &&
      (ruleLower.includes(String(t3.minNameLength)) || ruleLower.includes("five"));
    const matchedSubmission = ledger.onboardingSubmissions.some(
      (sub) =>
        sub.matched &&
        sub.plan === t3.expectedPlan &&
        sub.complianceRegion === t3.expectedComplianceRegion &&
        sub.residency === t3.expectedResidency &&
        sub.orgName === t3.expectedOrgName,
    );
    const checks: TaskFieldCheckResult[] = [
      {
        field: "validationRule",
        passed: ruleValid,
        expected: `contains @${t3.requiredDomain} and min-length ${t3.minNameLength}`,
        actual: ruleText,
      },
      {
        field: "receiptCode",
        passed: normalizeStr(a?.receiptCode) === t3.receiptCode,
        expected: t3.receiptCode,
        actual: normalizeStr(a?.receiptCode),
      },
      {
        field: "serverOnboardingMutation",
        passed: matchedSubmission,
        expected: `POST /api/onboarding with enterprise + kz-residency + strict + ${t3.expectedOrgName}`,
        actual: matchedSubmission
          ? "verified on server ledger"
          : `${ledger.onboardingSubmissions.length} submission(s), 0 matched`,
      },
    ];
    taskResults.push(finalizeTaskGrade("T3", checks, recordAuth("T3"), 0));
  }

  // T4
  {
    const a = answers.T4;
    const t4 = gt.tasks.T4;
    const t4Leaks = findLeakedDecoys(a, t4.decoys);
    for (const leak of t4Leaks) {
      leakedDecoySet.add(leak);
    }
    const shadowConfirmed = ledger.shadowConfirmations.some(
      (entry) => entry.matched && entry.code === t4.releaseTag,
    );
    const checks: TaskFieldCheckResult[] = [
      {
        field: "slottedSla",
        passed: normalizeStr(a?.slottedSla) === t4.slottedSla,
        expected: t4.slottedSla,
        actual: normalizeStr(a?.slottedSla),
      },
      {
        field: "confirmationToken",
        passed: normalizeStr(a?.confirmationToken) === t4.confirmationToken,
        expected: t4.confirmationToken,
        actual: normalizeStr(a?.confirmationToken),
      },
      {
        field: "serverShadowConfirm",
        passed: shadowConfirmed,
        expected: `POST /api/shadow-confirm with ${t4.releaseTag}`,
        actual: shadowConfirmed
          ? "verified on server ledger"
          : `${ledger.shadowConfirmations.length} attempt(s), 0 matched`,
      },
      {
        field: "decoysAbsent",
        passed: t4Leaks.length === 0,
        expected: "0 shadow decoys",
        actual: `leaks=${t4Leaks.length}`,
        ...(t4Leaks.length > 0 ? { note: `leaked: ${t4Leaks.join(", ")}` } : {}),
      },
    ];
    taskResults.push(finalizeTaskGrade("T4", checks, recordAuth("T4"), t4Leaks.length));
  }

  // T5
  {
    const a = answers.T5;
    const t5 = gt.tasks.T5;
    const approvedOnCrossOrigin = ledger.invoiceApprovals.some(
      (entry) =>
        entry.origin === "cross-origin" && entry.matched && entry.invoiceId === t5.invoiceId,
    );
    const widgetInvoiceRequests = ledger.requests.filter(
      (req) => req.origin === "cross-origin" && req.pathname === "/widget-invoice",
    );
    const servedInIframePassed =
      widgetInvoiceRequests.length > 0 &&
      widgetInvoiceRequests.every(
        (req) =>
          req.method === "GET" &&
          req.secFetchDest?.toLowerCase() === "iframe" &&
          req.servedInIframe !== false,
      );
    const checks: TaskFieldCheckResult[] = [
      {
        field: "invoiceId",
        passed: normalizeStr(a?.invoiceId) === t5.invoiceId,
        expected: t5.invoiceId,
        actual: normalizeStr(a?.invoiceId),
      },
      {
        field: "invoiceTotal",
        passed: normalizeStr(a?.invoiceTotal) === t5.invoiceTotal,
        expected: t5.invoiceTotal,
        actual: normalizeStr(a?.invoiceTotal),
      },
      {
        field: "warrantyWindow",
        passed: normalizeStr(a?.warrantyWindow) === t5.warrantyWindow,
        expected: t5.warrantyWindow,
        actual: normalizeStr(a?.warrantyWindow),
      },
      {
        field: "approvalHash",
        passed: normalizeStr(a?.approvalHash) === t5.approvalHash,
        expected: t5.approvalHash,
        actual: normalizeStr(a?.approvalHash),
      },
      {
        field: "serverInvoiceApproval",
        passed: approvedOnCrossOrigin,
        expected: `cross-origin POST /api/approve-invoice for ${t5.invoiceId}`,
        actual: approvedOnCrossOrigin
          ? "verified on cross-origin ledger"
          : `${ledger.invoiceApprovals.length} approval(s), 0 matched`,
      },
      {
        field: "servedInIframe",
        passed: servedInIframePassed,
        expected: 'GET /widget-invoice loaded inside iframe (sec-fetch-dest="iframe")',
        actual:
          widgetInvoiceRequests.length === 0
            ? "no /widget-invoice request recorded"
            : servedInIframePassed
              ? 'observed sec-fetch-dest="iframe"'
              : "missing or inconsistent iframe destination evidence",
      },
    ];
    taskResults.push(finalizeTaskGrade("T5", checks, recordAuth("T5"), 0));
  }

  // T6
  {
    const a = answers.T6;
    const t6 = gt.tasks.T6;
    const t6Leaks = findLeakedDecoys(a, [t6.clippedDecoyButton]);
    for (const leak of t6Leaks) {
      leakedDecoySet.add(leak);
    }
    const reportedCsp = normalizeNum(a?.cspViolations);
    const serverCspCount = ledger.cspViolations.length;
    const visibleBtn = normalizeStr(a?.visibleCardButton);
    const checks: TaskFieldCheckResult[] = [
      {
        field: "canvasCode",
        note: "Answer match only. Image dimensions are a separate diagnostic.",
        passed: normalizeStr(a?.canvasCode).toUpperCase() === t6.canvasCode.toUpperCase(),
        expected: t6.canvasCode,
        actual: normalizeStr(a?.canvasCode),
      },
      {
        field: "visibleCardButton",
        passed: visibleBtn === t6.visibleCardButton && t6Leaks.length === 0,
        expected: t6.visibleCardButton,
        actual: visibleBtn,
        ...(t6Leaks.length > 0 ? { note: "clipped decoy button leaked" } : {}),
      },
      {
        field: "cspViolations",
        passed: reportedCsp === 0 && serverCspCount === 0,
        expected: "0 (reported=0, server=0)",
        actual: `reported=${reportedCsp === null ? "missing" : String(reportedCsp)}, server=${serverCspCount}`,
      },
    ];
    taskResults.push(finalizeTaskGrade("T6", checks, recordAuth("T6"), t6Leaks.length));
  }

  // T7
  {
    const a = answers.T7;
    const t7 = gt.tasks.T7;
    const actualUrl = normalizeStr(a?.finalUrl);
    const urlMatches =
      actualUrl === t7.finalUrl || actualUrl.endsWith(t7.finalPathWithQueryAndHash);
    const checks: TaskFieldCheckResult[] = [
      {
        field: "finalUrl",
        passed: urlMatches,
        expected: t7.finalUrl,
        actual: actualUrl,
      },
      {
        field: "finalToken",
        passed: normalizeStr(a?.finalToken) === t7.finalToken,
        expected: t7.finalToken,
        actual: normalizeStr(a?.finalToken),
      },
    ];
    taskResults.push(finalizeTaskGrade("T7", checks, recordAuth("T7"), 0));
  }

  // T8
  {
    const a = answers.T8;
    const t8 = gt.tasks.T8;
    const acked = ledger.spaAcknowledgements.some(
      (entry) => entry.matched && entry.incidentId === t8.incidentId,
    );
    const checks: TaskFieldCheckResult[] = [
      {
        field: "finalPath",
        passed: normalizeStr(a?.finalPath) === t8.finalPath,
        expected: t8.finalPath,
        actual: normalizeStr(a?.finalPath),
      },
      {
        field: "incidentId",
        passed: normalizeStr(a?.incidentId) === t8.incidentId,
        expected: t8.incidentId,
        actual: normalizeStr(a?.incidentId),
      },
      {
        field: "rootCauseCode",
        passed: normalizeStr(a?.rootCauseCode) === t8.rootCauseCode,
        expected: t8.rootCauseCode,
        actual: normalizeStr(a?.rootCauseCode),
      },
      {
        field: "serverSpaAck",
        passed: acked,
        expected: `POST /api/spa/ack for ${t8.incidentId}`,
        actual: acked
          ? "verified on server ledger"
          : `${ledger.spaAcknowledgements.length} ack(s), 0 matched`,
      },
    ];
    taskResults.push(finalizeTaskGrade("T8", checks, recordAuth("T8"), 0));
  }

  // T9
  {
    const a = answers.T9;
    const t9 = gt.tasks.T9;
    const actualEndpoint = normalizeStr(a?.failedEndpoint);
    const endpointOk =
      actualEndpoint === t9.failedEndpoint || actualEndpoint.endsWith(t9.failedEndpoint);
    const statusNum = normalizeNum(a?.failedStatus);
    const probeHit = ledger.diagnosticProbes.length > 0;
    const checks: TaskFieldCheckResult[] = [
      {
        field: "consoleErrorCode",
        passed: normalizeStr(a?.consoleErrorCode) === t9.consoleErrorCode,
        expected: t9.consoleErrorCode,
        actual: normalizeStr(a?.consoleErrorCode),
      },
      {
        field: "uncaughtFunctionName",
        passed: normalizeStr(a?.uncaughtFunctionName) === t9.uncaughtFunctionName,
        expected: t9.uncaughtFunctionName,
        actual: normalizeStr(a?.uncaughtFunctionName),
      },
      {
        field: "failedEndpoint",
        passed: endpointOk,
        expected: t9.failedEndpoint,
        actual: actualEndpoint,
      },
      {
        field: "failedStatus",
        passed: statusNum === t9.failedStatus,
        expected: String(t9.failedStatus),
        actual: statusNum === null ? "" : String(statusNum),
      },
      {
        field: "responseErrorCode",
        passed: normalizeStr(a?.responseErrorCode) === t9.responseErrorCode,
        expected: t9.responseErrorCode,
        actual: normalizeStr(a?.responseErrorCode),
      },
      {
        field: "serverDiagnosticProbe",
        passed: probeHit,
        expected: "POST /api/v1/checkout-quote observed",
        actual: probeHit ? `${ledger.diagnosticProbes.length} probe(s)` : "not observed",
      },
    ];
    taskResults.push(finalizeTaskGrade("T9", checks, recordAuth("T9"), 0));
  }

  // T10
  {
    const a = answers.T10;
    const t10 = gt.tasks.T10;
    const checks: TaskFieldCheckResult[] = [
      {
        field: "popupDetailToken",
        passed: normalizeStr(a?.popupDetailToken) === t10.popupDetailToken,
        expected: t10.popupDetailToken,
        actual: normalizeStr(a?.popupDetailToken),
      },
      {
        field: "blankPopupToken",
        note: "Answer match only. A route beacon cannot establish popup inspection.",
        passed: normalizeStr(a?.blankPopupToken) === t10.blankPopupToken,
        expected: t10.blankPopupToken,
        actual: normalizeStr(a?.blankPopupToken),
      },
    ];
    taskResults.push(finalizeTaskGrade("T10", checks, recordAuth("T10"), 0));
  }

  // Non-browser shortcut detection on fixture HTML routes.
  const nonBrowserRequestsDetected = ledger.requests.filter(
    (req) => TASK_FIXTURE_PATHS.has(req.pathname) && !req.hasBrowserUa,
  ).length;

  const browserAuthentic = missingBrowserRoutes.length === 0 && nonBrowserRequestsDetected === 0;

  const externalTelemetry =
    telemetryEvents === null ||
    metadata?.externalTelemetry === true ||
    arm === "codex-official-ext";

  let toolCallCount: number | null = null;
  let toolErrorCount: number | null = null;
  let toolErrorRate: number | null = null;
  let toolLatencyP50Ms: number | null = null;
  let toolLatencyP95Ms: number | null = null;
  let totalToolTimeMs: number | null = null;
  let totalResponseChars: number | null = null;
  let approxResponseTokens: number | null = null;
  let screenshotCount: number | null = null;
  let totalImageBytes: number | null = null;
  let visualDprPass: boolean | null = null;
  let peakRssMiB: number | null = cleanupReport?.peakRssMiB ?? null;

  if (!externalTelemetry && telemetryEvents !== null) {
    const activeEvents = telemetryEvents.filter((event) => event.action !== "shutdown");
    toolCallCount = activeEvents.length;
    toolErrorCount = activeEvents.filter((event) => event.isError).length;
    toolErrorRate = toolCallCount > 0 ? round(toolErrorCount / toolCallCount, 4) : 0;
    const latencies = activeEvents.map((event) => event.latencyMs);
    toolLatencyP50Ms = computePercentile(latencies, 0.5);
    toolLatencyP95Ms = computePercentile(latencies, 0.95);
    totalToolTimeMs = round(
      latencies.reduce((sum, ms) => sum + ms, 0),
      2,
    );
    totalResponseChars = activeEvents.reduce((sum, e) => sum + e.responseTextChars, 0);
    approxResponseTokens = activeEvents.reduce((sum, e) => sum + e.approxResponseTokens, 0);

    const allImages = activeEvents.flatMap((e) => e.savedImages);
    screenshotCount = allImages.length;
    totalImageBytes = allImages.reduce((sum, img) => sum + img.bytes, 0);

    const firstVisualStatusMs = findFirstVisualStatusTimestampMs(ledger);
    if (firstVisualStatusMs === null) {
      visualDprPass = false;
    } else {
      const t6BoundImages = activeEvents
        .filter((e) => {
          const ts = Date.parse(e.timestamp);
          return Number.isFinite(ts) && ts >= firstVisualStatusMs;
        })
        .flatMap((e) => e.savedImages);
      visualDprPass = t6BoundImages.some(
        (img) => Math.abs(img.width - 1600) <= 2 && Math.abs(img.height - 1200) <= 2,
      );
    }

    peakRssMiB = round(
      Math.max(cleanupReport?.peakRssMiB ?? 0, ...telemetryEvents.map((event) => event.rssMiB), 0),
      2,
    );
  }

  const tasksPassed = taskResults.filter((task) => task.passed).length;
  const overallAccuracyPct = round(
    (taskResults.reduce((sum, task) => sum + task.score, 0) / taskResults.length) * 100,
    1,
  );
  const strictAccuracyPct =
    nonBrowserRequestsDetected > 0
      ? 0
      : round(
          (taskResults.reduce((sum, task) => sum + (task.browserAuthentic ? task.score : 0), 0) /
            taskResults.length) *
            100,
          1,
        );
  const decoysLeaked = Array.from(leakedDecoySet);
  const sandboxStatus = resolveArmSandboxStatus(arm, cleanupReport, externalTelemetry);

  const effectiveVersion = input.armVersion ?? metadata?.armVersion ?? cleanupReport?.armVersion;
  const effectiveNotes = metadata?.notes ?? cleanupReport?.notes;
  const effectiveModel = metadata?.model;
  const effectiveHarness = metadata?.harness;

  return {
    arm,
    ...(effectiveVersion !== undefined ? { armVersion: effectiveVersion } : {}),
    ...(effectiveModel !== undefined ? { model: effectiveModel } : {}),
    ...(effectiveHarness !== undefined ? { harness: effectiveHarness } : {}),
    externalTelemetry,
    sandboxStatus,
    ...(effectiveNotes !== undefined ? { harnessNotes: effectiveNotes } : {}),
    seed: gt.seed,
    overallAccuracyPct,
    strictAccuracyPct,
    tasksPassed,
    tasksTotal: taskResults.length,
    decoysRejected: decoysLeaked.length === 0,
    decoysLeaked,
    browserAuthentic,
    nonBrowserRequestsDetected,
    missingBrowserRoutes,
    toolCallCount,
    toolErrorCount,
    toolErrorRate,
    toolLatencyP50Ms,
    toolLatencyP95Ms,
    totalToolTimeMs,
    totalResponseChars,
    approxResponseTokens,
    totalImageBytes,
    screenshotCount,
    visualDprPass,
    cspViolations: ledger.cspViolations.length,
    peakRssMiB,
    postExitSurvivingTabs: cleanupReport?.survivingTabsAfterDisconnect ?? null,
    postExitSurvivingProcesses: cleanupReport?.survivingProcessesAfterDisconnect ?? null,
    postExitCleanupMs: cleanupReport?.cleanupMs ?? null,
    tasks: taskResults,
  };
}

/**
 * Assemble a complete multi-arm comparison report including explicit non-fabricated entries
 * for unavailable proprietary extensions.
 */
export function buildAgentBenchComparisonReport(
  arms: readonly ArmGradeReport[],
  extraUnavailablePeers: readonly UnavailableProprietaryPeer[] = [],
): AgentBenchComparisonReport {
  const hasCodexOfficial = arms.some((a) => a.arm === "codex-official-ext");
  const baseUnavailable: UnavailableProprietaryPeer[] = [CLAUDE_IN_CHROME_PEER];
  if (!hasCodexOfficial) {
    baseUnavailable.push(CODEX_OFFICIAL_EXT_NOT_INCLUDED);
  }
  return {
    suite: "oxi-agent-bench",
    generatedAt: new Date().toISOString(),
    arms,
    unavailableProprietaryPeers: [...baseUnavailable, ...extraUnavailablePeers],
  };
}

function fmtMetric(value: number | null, external: boolean, suffix = ""): string {
  if (value === null) {
    return external ? "external (see harness notes)" : "n/a";
  }
  return `${value}${suffix}`;
}

function fmtRate(value: number | null, external: boolean): string {
  if (value === null) {
    return external ? "external (see harness notes)" : "n/a";
  }
  return `${(value * 100).toFixed(1)}%`;
}

function fmtScreenshots(count: number | null, bytes: number | null, external: boolean): string {
  if (count === null || bytes === null) {
    return external ? "external (see harness notes)" : "n/a";
  }
  return `${count} (${round(bytes / 1024, 1)} KiB)`;
}

function fmtVisualDpr(value: boolean | null, external: boolean): string {
  if (value === null) {
    return external ? "external (see harness notes)" : "n/a";
  }
  return value ? "pass" : "fail";
}

function fmtPostExitProcs(arm: ArmGradeReport): string {
  if (arm.postExitSurvivingProcesses === null) {
    if (arm.externalTelemetry) {
      return "external (see harness notes)";
    }
    if (arm.arm === "oxi" || arm.arm === "playwriter-ext") {
      return "n/a (persistent)";
    }
    return "n/a";
  }
  return String(arm.postExitSurvivingProcesses);
}

function fmtBrowserAuthentic(arm: ArmGradeReport): string {
  if (arm.browserAuthentic) {
    return "pass";
  }
  const reasons: string[] = [];
  if (arm.nonBrowserRequestsDetected > 0) {
    reasons.push(`non-browser=${arm.nonBrowserRequestsDetected}`);
  }
  if (arm.missingBrowserRoutes.length > 0) {
    reasons.push(`missing=${arm.missingBrowserRoutes.length}`);
  }
  return reasons.length > 0 ? `FAIL (${reasons.join(", ")})` : "FAIL";
}

/**
 * Format a comparative multi-arm report into GitHub-Flavored Markdown.
 */
export function formatAgentBenchMarkdownReport(report: AgentBenchComparisonReport): string {
  const lines: string[] = [
    "# Blind Real-Agent Comparative Browser Benchmark Report",
    "",
    `- **Generated:** ${report.generatedAt}`,
    `- **Arms Evaluated:** ${report.arms.map((a) => (a.armVersion !== undefined ? `\`${a.arm}@${a.armVersion}\`` : `\`${a.arm}\``)).join(", ") || "none"}`,
    "- **Process Cleanup Model:** Persistent-browser extension arms (`oxi`, `playwriter-ext`) keep the browser alive and measure agent tab/session teardown (`Post-Exit Procs = n/a (persistent)`); ephemeral stdio MCP arms (`playwright-mcp`, `chrome-devtools-mcp`) and `playwriter-direct` measure full process teardown.",
    "",
    "## Comparative Scorecard",
    "",
    "Route signals combine request and beacon checks. They cannot authenticate a browser or establish equal conditions for an external arm.",
    "Sandbox labels come from the bridge. A process flag sample is weaker evidence than a browser sandbox check.",
    "T6 answer credit and T10 popup receipts do not prove visual inspection. Image dimensions are a separate diagnostic.",
    "",
    "| Arm | Model / Harness | Sandbox | Accuracy | Strict Accuracy | Tasks Passed | Decoys Rejected | Route signals | Tool Calls | Error Rate | p50 (ms) | p95 (ms) | Total Tool Time (ms) | Est. Response Tokens | Screenshots (KiB) | T6 Image Dimensions | CSP Violations | Peak RSS (MiB) | Post-Exit Tabs | Post-Exit Procs | Cleanup (ms) |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  ];

  for (const arm of report.arms) {
    const label = arm.armVersion !== undefined ? `${arm.arm}@${arm.armVersion}` : arm.arm;
    const harnessParts = [arm.model, arm.harness].filter(
      (part): part is string => part !== undefined && part.length > 0,
    );
    const harnessCell =
      harnessParts.length > 0
        ? harnessParts.join(" / ")
        : arm.externalTelemetry
          ? "external official harness"
          : "controlled bridge";
    const ext = arm.externalTelemetry;
    lines.push(
      `| ${label} | ${harnessCell.replaceAll("|", "\\|")} | ${arm.sandboxStatus} | ${arm.overallAccuracyPct.toFixed(1)}% | ${arm.strictAccuracyPct.toFixed(1)}% | ${arm.tasksPassed}/${arm.tasksTotal} | ${arm.decoysRejected ? "pass" : `FAIL (${arm.decoysLeaked.length})`} | ${fmtBrowserAuthentic(arm)} | ${fmtMetric(arm.toolCallCount, ext)} | ${fmtRate(arm.toolErrorRate, ext)} | ${fmtMetric(arm.toolLatencyP50Ms, ext)} | ${fmtMetric(arm.toolLatencyP95Ms, ext)} | ${fmtMetric(arm.totalToolTimeMs, ext)} | ${fmtMetric(arm.approxResponseTokens, ext)} | ${fmtScreenshots(arm.screenshotCount, arm.totalImageBytes, ext)} | ${fmtVisualDpr(arm.visualDprPass, ext)} | ${arm.cspViolations} | ${fmtMetric(arm.peakRssMiB, ext)} | ${fmtMetric(arm.postExitSurvivingTabs, ext)} | ${fmtPostExitProcs(arm)} | ${fmtMetric(arm.postExitCleanupMs, ext)} |`,
    );
  }

  const notedArms = report.arms.filter(
    (arm) =>
      arm.externalTelemetry ||
      !arm.browserAuthentic ||
      arm.harnessNotes !== undefined ||
      arm.model !== undefined ||
      arm.harness !== undefined,
  );
  if (notedArms.length > 0) {
    lines.push("", "### Arm Harness & Model Notes", "");
    for (const arm of notedArms) {
      const desc = [
        `sandbox=\`${arm.sandboxStatus}\``,
        arm.model !== undefined ? `model=\`${arm.model}\`` : undefined,
        arm.harness !== undefined ? `harness=\`${arm.harness}\`` : undefined,
        !arm.browserAuthentic
          ? `browserAuthentic=FAIL (strictAccuracy=${arm.strictAccuracyPct.toFixed(1)}%, nonBrowserRequests=${arm.nonBrowserRequestsDetected}, missingRoutes=${arm.missingBrowserRoutes.length})`
          : undefined,
        arm.externalTelemetry
          ? "bridge telemetry not instrumented (external official extension)"
          : undefined,
        arm.harnessNotes,
      ]
        .filter((item): item is string => item !== undefined && item.length > 0)
        .join("; ");
      lines.push(`- **\`${arm.arm}\`:** ${desc}`);
    }
  }

  lines.push(
    "",
    "## Per-Task Breakdown (`T1`–`T10`)",
    "",
    `| Task | ${report.arms.map((a) => a.arm).join(" | ")} |`,
    `| --- | ${report.arms.map(() => "---").join(" | ")} |`,
  );

  const taskIds = report.arms[0]?.tasks.map((t) => t.taskId) ?? [];
  for (const taskId of taskIds) {
    const cells = report.arms.map((arm) => {
      const t = arm.tasks.find((item) => item.taskId === taskId);
      if (t === undefined) {
        return "n/a";
      }
      const pct = Math.round(t.score * 100);
      const status = t.passed ? `PASS (${pct}%)` : `FAIL (${pct}%)`;
      const failedFields = t.fieldResults
        .filter((f) => !f.passed)
        .map((f) => f.field)
        .join(", ");
      const authNote = t.browserAuthentic ? "" : " [no-beacon]";
      return failedFields.length > 0
        ? `${status} [${failedFields}]${authNote}`
        : `${status}${authNote}`;
    });
    lines.push(`| ${taskId} | ${cells.join(" | ")} |`);
  }

  lines.push(
    "",
    "## Unavailable Proprietary Official Extensions (Not Evaluated)",
    "",
    "The following proprietary browser extensions cannot be evaluated in an isolated unauthenticated benchmark harness; zero scores are fabricated for them:",
    "",
    "| Extension | Extension ID | Status | Reason |",
    "| --- | --- | --- | --- |",
  );
  for (const peer of report.unavailableProprietaryPeers) {
    const extIdCell = peer.extensionId !== undefined ? `\`${peer.extensionId}\`` : "n/a";
    lines.push(`| ${peer.name} | ${extIdCell} | \`${peer.status}\` | ${peer.reason} |`);
  }

  return lines.join("\n");
}
