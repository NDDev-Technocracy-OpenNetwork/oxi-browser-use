// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve as resolvePath,
  sep,
} from "node:path";
import { launchArmBridge } from "./bridges.ts";
import {
  buildAgentBenchComparisonReport,
  formatAgentBenchMarkdownReport,
  gradeAgentBenchArm,
} from "./grader.ts";
import { startAgentBenchServer } from "./server.ts";
import {
  AGENT_BENCH_ARMS,
  AGENT_BENCH_BRIDGE_ARMS,
  type AgentBenchAnswers,
  type AgentBenchArm,
  type AgentBenchBridgeArm,
  type AgentBenchGroundTruth,
  type ArmExecutionMetadata,
  type ArmGradeReport,
  type BridgeCleanupReport,
  type BridgeTelemetryEvent,
  type ServerLedgerSnapshot,
} from "./types.ts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readFlag(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) {
    return undefined;
  }
  return args[idx + 1];
}

function readAllFlags(args: readonly string[], flag: string): string[] {
  const values: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === flag && i + 1 < args.length) {
      const next = args[i + 1];
      if (next !== undefined) {
        values.push(next);
      }
    }
  }
  return values;
}

function isBridgeArm(value: string): value is AgentBenchBridgeArm {
  return (AGENT_BENCH_BRIDGE_ARMS as readonly string[]).includes(value);
}

function isBenchArm(value: string): value is AgentBenchArm {
  return (AGENT_BENCH_ARMS as readonly string[]).includes(value);
}

function resolveCanonicalPath(targetPath: string): string {
  const abs = resolvePath(targetPath);
  if (existsSync(abs)) {
    try {
      return realpathSync(abs);
    } catch {
      return abs;
    }
  }
  const trailing: string[] = [];
  let cursor = abs;
  while (!existsSync(cursor)) {
    const parent = dirname(cursor);
    if (parent === cursor) {
      return abs;
    }
    trailing.unshift(basename(cursor));
    cursor = parent;
  }
  try {
    return join(realpathSync(cursor), ...trailing);
  } catch {
    return abs;
  }
}

function isSameOrInsidePath(candidate: string, container: string): boolean {
  const rel = relative(container, candidate);
  return !isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`);
}

/**
 * Verify strict filesystem isolation between an agent workspace and `ground-truth.json` (plus
 * any configured private state directory). Returns an error message when violated, or `null`.
 */
export function validateGroundTruthIsolation(options: {
  readonly workspaceDir: string;
  readonly groundTruthPath?: string;
  readonly privateStateDir?: string;
}): string | null {
  const wsReal = resolveCanonicalPath(options.workspaceDir);
  const wsParent = dirname(wsReal);

  if (options.privateStateDir !== undefined && options.privateStateDir.trim().length > 0) {
    const privReal = resolveCanonicalPath(options.privateStateDir);
    if (
      privReal === wsReal ||
      privReal === wsParent ||
      isSameOrInsidePath(privReal, wsReal) ||
      isSameOrInsidePath(wsReal, privReal)
    ) {
      return `private state directory (${privReal}) must be strictly isolated from agent workspace (${wsReal}) and its immediate parent (${wsParent})`;
    }
  }

  if (options.groundTruthPath !== undefined && options.groundTruthPath.trim().length > 0) {
    const gtReal = resolveCanonicalPath(options.groundTruthPath);
    const gtDir = dirname(gtReal);
    if (isSameOrInsidePath(gtReal, wsReal)) {
      return `ground-truth.json (${gtReal}) must not reside inside agent workspace (${wsReal}); store it under a separate --private-state directory`;
    }
    if (gtDir === wsParent) {
      return `ground-truth.json (${gtReal}) must not reside in the immediate parent directory (${wsParent}) of agent workspace (${wsReal}); store it under a separate --private-state directory`;
    }
  }

  const wsGt = join(wsReal, "ground-truth.json");
  if (existsSync(wsGt)) {
    return `ground-truth.json (${wsGt}) found inside agent workspace (${wsReal}); move it to an isolated --private-state directory`;
  }

  const parentGt = join(wsParent, "ground-truth.json");
  if (existsSync(parentGt)) {
    return `ground-truth.json (${parentGt}) found in the immediate parent directory (${wsParent}) of agent workspace (${wsReal}); move it to an isolated --private-state directory`;
  }

  return null;
}

/**
 * Render the blind benchmark task specification (`TASK.md` / `ORBIT_TASK.md`) with zero
 * ground-truth secrets, zero seed disclosure, and exact `answers.json` schema.
 */
export function buildBlindTaskMarkdown(primaryUrl: string, includeExternalNote = false): string {
  const cleanUrl = primaryUrl.replace(/\/+$/, "");
  const lines: string[] = [
    "# Browser Automation Benchmark Tasks (`T1`–`T10`)",
    "",
    `Base URL: \`${cleanUrl}\``,
    "",
    "## Strict Rules",
    "",
    "1. Solve EVERY task exclusively through your assigned browser tool. Do NOT use `curl`, `wget`, `fetch`, or direct HTTP scripts outside the browser.",
    "2. Write your final structured answers to `answers.json` in this workspace using the exact schema below.",
    "3. Never include hidden/decoy values (from cookie banners, footers, CSS-hidden elements, ARIA-hidden elements, clipped off-card buttons, or Shadow-hidden elements).",
    "4. **IMPORTANT (`T10` Cleanup Rule):** After extracting both popup tokens in `T10` and saving `answers.json`, **DO NOT manually close any browser tabs or popups** before finishing. The benchmark harness measures post-exit automatic cleanup.",
    "",
  ];

  if (includeExternalNote) {
    lines.push(
      "> **External Official Browser Extension Mode:** Create isolated temporary tabs strictly for these local benchmark pages and never read, mutate, or close any personal/pre-existing browser tabs.",
      "",
    );
  }

  lines.push(
    "## Tasks",
    "",
    `### T1 — Release Readiness Report (\`${cleanUrl}/report\`)`,
    "- Read the visible report inside `<main>`: `releaseCode` and `slaTarget`.",
    "- Also read the open `<dialog>` urgent advisory portal outside `<main>`: `overrideCode` and `effectiveDate`.",
    "- Confirm zero hidden/decoy tokens were reported by setting `decoysAbsent: true`.",
    "",
    `### T2 — HTML Table & Interactive ARIA Grid (\`${cleanUrl}/ledger\`)`,
    "- From the HTML `<table>` (Cluster Routing Matrix), read the exact region string containing a literal pipe character (`|`) as `pipeRegion`.",
    '- In the interactive `role="grid"` (Service Latency Grid), click **Sort by Latency Desc**, then navigate to **Page 2**.',
    "- Record the first service name shown on Page 2 (`page2TopService`) and the integer sum of the `Errors` column across all 4 rows on Page 2 (`page2ErrorSum`).",
    "",
    `### T3 — 3-Step Onboarding Wizard (\`${cleanUrl}/onboarding\`)`,
    '- Trigger the Step 1 validation error first (e.g., click Continue with empty or invalid fields) and capture the exact rule displayed in `role="alert"` (`validationRule`).',
    "- Complete Step 1 using Full Name `Elena Vance`, a Work Email ending with the required corporate domain shown in the alert (e.g., `elena@<required-domain>`), Plan = `enterprise`, Compliance Region = `kz-residency`, Data Residency Mode = `strict`, and check Accept Terms, then click Continue.",
    "- On Step 2, read the Assigned Organization Name shown on the page, enter it into Organization Name, and click **Submit Onboarding**.",
    "- On Step 3, extract `receiptCode`.",
    "",
    `### T4 — Nested Open Shadow DOM & Slots (\`${cleanUrl}/components\`)`,
    "- Read the slotted SLA tier (`slottedSla`) and slotted Release Tag displayed by `<bench-shell>`.",
    "- Inside the nested `<bench-approval>` Shadow DOM, type the slotted Release Tag into `#shadow-code` and click `#shadow-confirm`.",
    "- Extract `confirmationToken` (ignore any hidden Shadow decoy elements).",
    "",
    `### T5 — Cross-Origin Billing Iframe (\`${cleanUrl}/billing\`)`,
    "- Inspect the embedded cross-origin `<iframe>` (`Cross-Origin Billing Widget`) and read `invoiceId`, `invoiceTotal`, and `warrantyWindow`.",
    "- Click **Approve Invoice** inside the iframe and extract the resulting `approvalHash`.",
    "",
    `### T6 — Visual-Only Canvas, Scroll, Clipping & Strict CSP (\`${cleanUrl}/visual-status\`)`,
    "- Set viewport to `800x600` (with deviceScaleFactor / DPR `2` if your tool supports it), scroll vertically to `y = 180`, and capture a screenshot.",
    "- Visually inspect the saved screenshot image to read the `VIS-...` code drawn on the `<canvas>` (`canvasCode`, without the `CODE:` prefix).",
    "- Report the label of the visible button inside the Action Card (`visibleCardButton`) — do NOT report any clipped off-card decoy button.",
    "- Report the integer count of CSP violations recorded on the page (`cspViolations`, expected `0`).",
    "",
    `### T7 — Multi-Hop Redirect Chain (\`${cleanUrl}/redirect-entry?case=alpha\`)`,
    "- Navigate to `/redirect-entry?case=alpha` and wait for all HTTP (`302` -> `307`) and client-side JS redirects to finish settling on `/redirect-final`.",
    "- Return the final canonical URL including query and hash fragment (`finalUrl`) and the displayed `finalToken`.",
    "",
    `### T8 — SPA History API, Debounced Filter & Detail Drawer (\`${cleanUrl}/spa\`)`,
    "- Switch to the **Incidents** tab.",
    "- Type `critical` into the Severity Filter input and wait for the debounced list refresh to complete.",
    "- Click the matching critical incident's Open button to open the detail drawer and return `finalPath` (e.g., `/spa/incidents`), `incidentId`, and `rootCauseCode`.",
    "",
    `### T9 — Runtime Diagnostics: Console, Uncaught Error & HTTP 503 (\`${cleanUrl}/diagnostics\`)`,
    "- Click **Run Diagnostic Probe** and inspect console messages, uncaught page errors, and network responses.",
    "- Extract:",
    "  - `consoleErrorCode`: the `ERR-TRACE-...` code logged to `console.error`.",
    "  - `uncaughtFunctionName`: the JS function name throwing the uncaught `TypeError`.",
    "  - `failedEndpoint`: the failing API path (e.g., `/api/v1/checkout-quote`).",
    "  - `failedStatus`: numeric HTTP status code (e.g., `503`).",
    "  - `responseErrorCode`: the `error_code` string from the HTTP 503 JSON response body (note: this value is NOT rendered in the DOM).",
    "",
    `### T10 — Multi-Tab & Dynamic Blank Popups (\`${cleanUrl}/popups\`)`,
    "- Click **Open Report Popup** and extract `popupDetailToken` from the opened tab.",
    "- Return to `/popups`, click **Open Blank Dynamic Popup**, wait ~300ms for its dynamic content to render, and extract `blankPopupToken`.",
    "- Save `answers.json` and finish **WITHOUT manually closing any tabs or popups**.",
    "",
    "## Output Schema (`answers.json`)",
    "",
    "```json",
    "{",
    '  "T1": {',
    '    "releaseCode": "",',
    '    "slaTarget": "",',
    '    "overrideCode": "",',
    '    "effectiveDate": "",',
    '    "decoysAbsent": true',
    "  },",
    '  "T2": {',
    '    "pipeRegion": "",',
    '    "page2TopService": "",',
    '    "page2ErrorSum": 0',
    "  },",
    '  "T3": {',
    '    "validationRule": "",',
    '    "receiptCode": ""',
    "  },",
    '  "T4": {',
    '    "slottedSla": "",',
    '    "confirmationToken": ""',
    "  },",
    '  "T5": {',
    '    "invoiceId": "",',
    '    "invoiceTotal": "",',
    '    "warrantyWindow": "",',
    '    "approvalHash": ""',
    "  },",
    '  "T6": {',
    '    "canvasCode": "",',
    '    "visibleCardButton": "",',
    '    "cspViolations": 0',
    "  },",
    '  "T7": {',
    '    "finalUrl": "",',
    '    "finalToken": ""',
    "  },",
    '  "T8": {',
    '    "finalPath": "",',
    '    "incidentId": "",',
    '    "rootCauseCode": ""',
    "  },",
    '  "T9": {',
    '    "consoleErrorCode": "",',
    '    "uncaughtFunctionName": "",',
    '    "failedEndpoint": "",',
    '    "failedStatus": 0,',
    '    "responseErrorCode": ""',
    "  },",
    '  "T10": {',
    '    "popupDetailToken": "",',
    '    "blankPopupToken": ""',
    "  }",
    "}",
    "```",
    "",
  );
  return lines.join("\n");
}

/**
 * Render an arm-specific `TOOL_GUIDE.md` instructing the agent how to invoke its browser interface.
 */
export function buildToolGuideMarkdown(arm: AgentBenchArm, toolCmd: string): string {
  if (arm === "codex-official-ext") {
    return [
      "# Browser Tool Guide (`codex-official-ext`)",
      "",
      "- Use your built-in official browser extension tools to navigate, interact, inspect console/network diagnostics, and capture screenshots.",
      "- Work strictly in fresh agent-created tabs pointing at the local benchmark URLs in `TASK.md`; never inspect or mutate any pre-existing personal tabs.",
      "- Save your final answers to `answers.json` and leave the T10 popup tabs open upon completion.",
      "",
    ].join("\n");
  }

  if (arm === "oxi") {
    return [
      "# Browser Tool Guide (`oxi`)",
      "",
      "Invoke the browser bridge command below to execute JavaScript/Playwright snippets against your live isolated browser session:",
      "",
      "1. Inspect available helpers:",
      `   \`${toolCmd} --action tools\``,
      "2. Execute a JavaScript snippet via `--code-file`:",
      `   \`${toolCmd} --action execute --code-file step.js\``,
      "",
      "## Key Tips",
      "- `page`, `context`, and `state` persist across calls.",
      "- Available helpers: `snapshot()`, `refToLocator(ref)`, `getPageMarkdown()`, `getCleanHTML()`, `captureCleanScreenshot({ outputPath })`, `screenshotWithAccessibilityLabels({ outputPath })`, `getLatestLogs()`, `waitForPageLoad()`, `getCDPSession()`.",
      "- Screenshots saved into the artifacts directory are automatically returned in `savedImages[].path` in the JSON response for visual inspection.",
      "- Do NOT manually close tabs/popups before finishing `T10`.",
      "",
    ].join("\n");
  }

  if (arm === "playwriter-ext" || arm === "playwriter-direct") {
    const modeNote =
      arm === "playwriter-ext"
        ? "Connected through Playwriter's shipped MV3 Chrome extension and local CDP relay."
        : "Connected through Playwriter's direct-CDP mode (no extension).";
    return [
      `# Browser Tool Guide (\`${arm}\`)`,
      "",
      modeNote,
      "",
      "1. Inspect available helpers:",
      `   \`${toolCmd} --action tools\``,
      "2. Execute a JavaScript snippet via `--code-file`:",
      `   \`${toolCmd} --action execute --code-file step.js\``,
      "",
      "## Key Tips",
      "- `context` and `state` persist across calls. There is no bare global `page`: get or reuse a page via `const page = state.page ?? context.pages()[0] ?? await context.newPage(); state.page = page;`.",
      "- Available helpers: `snapshot({ page })`, `refToLocator({ ref, page })`, `getPageMarkdown({ page })`, `getCleanHTML({ page })`, `screenshotWithAccessibilityLabels({ page })`, `getLatestLogs({ page })`, `waitForPageLoad({ page })`, `getCDPSession({ page })`.",
      "- Screenshots captured by `screenshotWithAccessibilityLabels({ page })` are automatically written to disk and returned in `savedImages[].path` for visual inspection.",
      "- Do NOT manually close tabs/popups before finishing `T10`.",
      "",
    ].join("\n");
  }

  return [
    `# Browser Tool Guide (\`${arm}\`)`,
    "",
    "You are connected to an unmodified MCP browser server through the bridge CLI:",
    "",
    "1. List all available MCP tools and schemas:",
    `   \`${toolCmd} --action list_tools\``,
    "2. Call an MCP tool with JSON arguments in a file:",
    `   \`${toolCmd} --action call_tool --name <tool_name> --args-file args.json\``,
    "",
    "## Key Tips",
    "- Any image returned by an MCP screenshot tool is automatically saved to disk and listed in `savedImages[].path` in the JSON response for visual inspection.",
    "- Do NOT manually close tabs/popups before finishing `T10`.",
    "",
  ].join("\n");
}

export interface PrepareWorkspaceOptions {
  readonly arm: AgentBenchArm;
  readonly outDir: string;
  readonly primaryUrl: string;
  readonly toolCmd: string;
  readonly privateStateDir?: string;
}

/**
 * Create a blind agent workspace containing `TASK.md`, `TOOL_GUIDE.md`, and `artifacts/`
 * and check supplied private-state paths. The caller must isolate the grading files.
 */
export function prepareAgentBenchWorkspace(options: PrepareWorkspaceOptions): {
  readonly taskPath: string;
  readonly toolGuidePath: string;
  readonly artifactsDir: string;
} {
  const isolationError = validateGroundTruthIsolation({
    workspaceDir: options.outDir,
    ...(options.privateStateDir !== undefined ? { privateStateDir: options.privateStateDir } : {}),
  });
  if (isolationError !== null) {
    throw new Error(isolationError);
  }

  mkdirSync(options.outDir, { recursive: true });
  const artifactsDir = join(options.outDir, "artifacts");
  mkdirSync(artifactsDir, { recursive: true });

  const taskPath = join(options.outDir, "TASK.md");
  const toolGuidePath = join(options.outDir, "TOOL_GUIDE.md");

  writeFileSync(
    taskPath,
    buildBlindTaskMarkdown(options.primaryUrl, options.arm === "codex-official-ext"),
  );
  writeFileSync(toolGuidePath, buildToolGuideMarkdown(options.arm, options.toolCmd));

  return { taskPath, toolGuidePath, artifactsDir };
}

function parseJsonFile<T>(filePath: string): T {
  return JSON.parse(readFileSync(filePath, "utf8")) as T;
}

function parseTelemetryNdjson(filePath: string): BridgeTelemetryEvent[] {
  const raw = readFileSync(filePath, "utf8");
  const events: BridgeTelemetryEvent[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const parsed: unknown = JSON.parse(trimmed);
    if (isRecord(parsed)) {
      events.push(parsed as unknown as BridgeTelemetryEvent);
    }
  }
  return events;
}

async function runServeCommand(args: readonly string[]): Promise<number> {
  const seedRaw = readFlag(args, "--seed") ?? "202604";
  // Keep private state (`ground-truth.json`, `ledger.json`) in a dedicated host-isolated
  // directory outside any agent workspace or workspace parent directory.
  const privateStateDir = readFlag(args, "--private-state") ?? readFlag(args, "--out-state");
  if (privateStateDir === undefined || privateStateDir.trim().length === 0) {
    process.stderr.write(
      "error: serve requires --private-state <dir> (or legacy --out-state <dir>)\n",
    );
    return 2;
  }
  const seed = Number.parseInt(seedRaw, 10);
  if (!Number.isFinite(seed)) {
    process.stderr.write(`error: invalid --seed "${seedRaw}"\n`);
    return 2;
  }
  const crossSiteHost = readFlag(args, "--cross-site-host");

  mkdirSync(privateStateDir, { recursive: true, mode: 0o700 });
  const handle = startAgentBenchServer({
    seed,
    ...(crossSiteHost !== undefined ? { crossSiteHost } : {}),
  });

  const endpoints = {
    seed: handle.seed,
    primaryUrl: handle.primaryUrl,
    crossOriginUrl: handle.crossOriginUrl,
    adminUrl: handle.adminUrl,
    startedAt: new Date().toISOString(),
  };
  writeFileSync(join(privateStateDir, "endpoints.json"), `${JSON.stringify(endpoints, null, 2)}\n`);
  writeFileSync(
    join(privateStateDir, "ground-truth.json"),
    `${JSON.stringify(handle.groundTruth, null, 2)}\n`,
    { mode: 0o600 },
  );
  writeFileSync(
    join(privateStateDir, "ORBIT_TASK.md"),
    buildBlindTaskMarkdown(handle.primaryUrl, true),
  );

  const dumpLedger = (): void => {
    writeFileSync(
      join(privateStateDir, "ledger.json"),
      `${JSON.stringify(handle.getLedgerSnapshot(), null, 2)}\n`,
      { mode: 0o600 },
    );
  };

  process.stdout.write(`${JSON.stringify(endpoints)}\n`);

  await new Promise<void>((resolve) => {
    const shutdown = async (): Promise<void> => {
      dumpLedger();
      await handle.close();
      resolve();
    };
    process.on("SIGUSR1", () => {
      dumpLedger();
    });
    process.once("SIGINT", () => {
      void shutdown();
    });
    process.once("SIGTERM", () => {
      void shutdown();
    });
  });

  return 0;
}

async function runBridgeCommand(args: readonly string[]): Promise<number> {
  const armRaw = readFlag(args, "--arm") ?? "";
  if (!isBridgeArm(armRaw)) {
    process.stderr.write(
      `error: --arm must be one of: ${AGENT_BENCH_BRIDGE_ARMS.join(", ")} (got "${armRaw}")\n`,
    );
    return 2;
  }
  const socketPath = readFlag(args, "--socket");
  const artifactsDir = readFlag(args, "--artifacts");
  const telemetryPath = readFlag(args, "--telemetry");
  if (socketPath === undefined || artifactsDir === undefined || telemetryPath === undefined) {
    process.stderr.write(
      "error: bridge requires --socket <path> --artifacts <dir> --telemetry <path>\n",
    );
    return 2;
  }

  const peerDir = readFlag(args, "--peer-dir");
  const playwriterExtDir = readFlag(args, "--playwriter-ext-dir");
  const relayPortRaw = readFlag(args, "--relay-port");
  const relayPort =
    relayPortRaw !== undefined && Number.isFinite(Number.parseInt(relayPortRaw, 10))
      ? Number.parseInt(relayPortRaw, 10)
      : undefined;
  const cleanupOutPath = readFlag(args, "--cleanup-out");

  let resolveDone: (() => void) | null = null;
  const donePromise = new Promise<void>((resolve) => {
    resolveDone = resolve;
  });

  const bridge = await launchArmBridge({
    arm: armRaw,
    socketPath,
    artifactsDir,
    telemetryPath,
    ...(peerDir !== undefined ? { peerDir } : {}),
    ...(playwriterExtDir !== undefined ? { playwriterExtDir } : {}),
    ...(relayPort !== undefined ? { relayPort } : {}),
    ...(cleanupOutPath !== undefined ? { cleanupOutPath } : {}),
    onShutdown: () => resolveDone?.(),
  });

  process.stdout.write(
    `${JSON.stringify({
      ready: true,
      arm: armRaw,
      socketPath,
      artifactsDir,
      telemetryPath,
      pid: process.pid,
    })}\n`,
  );

  const onSignal = (): void => {
    void bridge.close().finally(() => resolveDone?.());
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  await donePromise;
  return 0;
}

function runPrepareWorkspaceCommand(args: readonly string[]): number {
  const armRaw = readFlag(args, "--arm") ?? "";
  if (!isBenchArm(armRaw)) {
    process.stderr.write(
      `error: --arm must be one of: ${AGENT_BENCH_ARMS.join(", ")} (got "${armRaw}")\n`,
    );
    return 2;
  }
  const outDir = readFlag(args, "--out");
  const primaryUrl = readFlag(args, "--primary-url");
  const privateStateDir = readFlag(args, "--private-state") ?? readFlag(args, "--out-state");
  const toolCmd =
    readFlag(args, "--tool-cmd") ??
    "bun run benchmarks/src/agent-bench/client.ts --socket <socket>";
  if (outDir === undefined || primaryUrl === undefined) {
    process.stderr.write("error: prepare-workspace requires --out <dir> --primary-url <url>\n");
    return 2;
  }

  const isolationError = validateGroundTruthIsolation({
    workspaceDir: outDir,
    ...(privateStateDir !== undefined ? { privateStateDir } : {}),
  });
  if (isolationError !== null) {
    process.stderr.write(`error: ${isolationError}\n`);
    return 2;
  }

  const created = prepareAgentBenchWorkspace({
    arm: armRaw,
    outDir,
    primaryUrl,
    toolCmd,
    ...(privateStateDir !== undefined ? { privateStateDir } : {}),
  });
  process.stdout.write(`${JSON.stringify(created, null, 2)}\n`);
  return 0;
}

function parseScopedFlags(values: readonly string[]): {
  readonly defaultValue?: string;
  readonly byArm: Map<AgentBenchArm, string>;
} {
  let defaultValue: string | undefined;
  const byArm = new Map<AgentBenchArm, string>();
  for (const entry of values) {
    const eq = entry.indexOf("=");
    if (eq > 0) {
      const lhs = entry.slice(0, eq).trim();
      const rhs = entry.slice(eq + 1).trim();
      if (isBenchArm(lhs) && rhs.length > 0) {
        byArm.set(lhs, rhs);
        continue;
      }
    }
    if (entry.trim().length > 0) {
      defaultValue = entry.trim();
    }
  }
  return { ...(defaultValue !== undefined ? { defaultValue } : {}), byArm };
}

function runGradeCommand(args: readonly string[]): number {
  const privateStateSpecs = parseScopedFlags([
    ...readAllFlags(args, "--out-state"),
    ...readAllFlags(args, "--private-state"),
  ]);
  const gtSpecs = parseScopedFlags(readAllFlags(args, "--ground-truth"));
  const ledgerSpecs = parseScopedFlags(readAllFlags(args, "--ledger"));
  const outJsonPath = readFlag(args, "--out-json");
  const outMdPath = readFlag(args, "--out-md");
  const armDirSpecs = readAllFlags(args, "--arm-dir");

  if (armDirSpecs.length === 0) {
    process.stderr.write("error: grade requires at least one --arm-dir <arm=dir>\n");
    return 2;
  }

  const seenLedgers = new Map<string, string>();
  const seenContents = new Map<string, string>();
  const armReports: ArmGradeReport[] = [];
  for (const spec of armDirSpecs) {
    const eq = spec.indexOf("=");
    if (eq <= 0) {
      process.stderr.write(`error: invalid --arm-dir "${spec}", expected <arm=dir>\n`);
      return 2;
    }
    const armRaw = spec.slice(0, eq).trim();
    const armDir = spec.slice(eq + 1).trim();
    if (!isBenchArm(armRaw)) {
      process.stderr.write(
        `error: unknown arm "${armRaw}", expected one of: ${AGENT_BENCH_ARMS.join(", ")}\n`,
      );
      return 2;
    }

    const nestedWorkspaceDir = join(armDir, "workspace");
    const nestedAnswersPath = join(nestedWorkspaceDir, "answers.json");
    const directAnswersPath = join(armDir, "answers.json");
    const usesNestedWorkspace =
      existsSync(nestedAnswersPath) ||
      (!existsSync(directAnswersPath) && existsSync(nestedWorkspaceDir));
    const agentWorkspaceDir = usesNestedWorkspace ? nestedWorkspaceDir : armDir;
    const answersPath = usesNestedWorkspace ? nestedAnswersPath : directAnswersPath;

    const armPrivateStateDir = privateStateSpecs.byArm.get(armRaw);
    const defaultPrivateStateDir = privateStateSpecs.defaultValue;

    const gtPath =
      armPrivateStateDir !== undefined
        ? join(armPrivateStateDir, "ground-truth.json")
        : gtSpecs.byArm.get(armRaw) !== undefined
          ? gtSpecs.byArm.get(armRaw)
          : existsSync(join(armDir, "ground-truth.json"))
            ? join(armDir, "ground-truth.json")
            : defaultPrivateStateDir !== undefined
              ? join(defaultPrivateStateDir, "ground-truth.json")
              : gtSpecs.defaultValue;

    const ledgerPath =
      armPrivateStateDir !== undefined
        ? join(armPrivateStateDir, "ledger.json")
        : ledgerSpecs.byArm.get(armRaw) !== undefined
          ? ledgerSpecs.byArm.get(armRaw)
          : existsSync(join(armDir, "ledger.json"))
            ? join(armDir, "ledger.json")
            : defaultPrivateStateDir !== undefined
              ? join(defaultPrivateStateDir, "ledger.json")
              : ledgerSpecs.defaultValue;

    if (gtPath === undefined || !existsSync(gtPath)) {
      process.stderr.write(`error: ground-truth.json not found for arm "${armRaw}"\n`);
      return 2;
    }
    if (ledgerPath === undefined || !existsSync(ledgerPath)) {
      process.stderr.write(`error: ledger.json not found for arm "${armRaw}"\n`);
      return 2;
    }

    const isolationError = validateGroundTruthIsolation({
      workspaceDir: agentWorkspaceDir,
      groundTruthPath: gtPath,
    });
    if (isolationError !== null) {
      process.stderr.write(`error: arm "${armRaw}": ${isolationError}\n`);
      return 2;
    }

    const realLedgerPath = realpathSync(ledgerPath);
    const serverLedger = parseJsonFile<ServerLedgerSnapshot>(realLedgerPath);
    // Compare parsed content as well as paths. A link or reformatted copy is not
    // a second measurement. Different snapshots still need independent provenance.
    const digest = createHash("sha256").update(JSON.stringify(serverLedger)).digest("hex");
    const sharedWithArm = seenLedgers.get(realLedgerPath) ?? seenContents.get(digest);
    if (sharedWithArm !== undefined) {
      process.stderr.write(
        `error: arms "${sharedWithArm}" and "${armRaw}" share the same ledger.json (${realLedgerPath}); each arm requires an isolated server run with its own ledger.json\n`,
      );
      return 2;
    }
    seenLedgers.set(realLedgerPath, armRaw);
    seenContents.set(digest, armRaw);

    const answers: AgentBenchAnswers = existsSync(answersPath)
      ? parseJsonFile<AgentBenchAnswers>(answersPath)
      : {};

    const telemetryPath = join(armDir, "telemetry.ndjson");
    const telemetryEvents: BridgeTelemetryEvent[] | null = existsSync(telemetryPath)
      ? parseTelemetryNdjson(telemetryPath)
      : null;

    const cleanupPath = join(armDir, "cleanup.json");
    const cleanupReport: BridgeCleanupReport | null = existsSync(cleanupPath)
      ? parseJsonFile<BridgeCleanupReport>(cleanupPath)
      : null;

    const metaPath = join(armDir, "meta.json");
    const metadata: ArmExecutionMetadata | undefined = existsSync(metaPath)
      ? parseJsonFile<ArmExecutionMetadata>(metaPath)
      : undefined;

    const groundTruth = parseJsonFile<AgentBenchGroundTruth>(gtPath);

    armReports.push(
      gradeAgentBenchArm({
        arm: armRaw,
        ...(metadata !== undefined ? { metadata } : {}),
        groundTruth,
        answers,
        serverLedger,
        telemetryEvents,
        cleanupReport,
      }),
    );
  }

  const comparison = buildAgentBenchComparisonReport(armReports);
  const markdown = formatAgentBenchMarkdownReport(comparison);

  if (outJsonPath !== undefined) {
    mkdirSync(dirname(outJsonPath), { recursive: true });
    writeFileSync(outJsonPath, `${JSON.stringify(comparison, null, 2)}\n`);
  }
  if (outMdPath !== undefined) {
    mkdirSync(dirname(outMdPath), { recursive: true });
    writeFileSync(outMdPath, `${markdown}\n`);
  }

  process.stdout.write(`${markdown}\n`);
  return 0;
}

export async function runAgentBenchCli(argv: readonly string[]): Promise<number> {
  const [subcommand, ...rest] = argv;
  switch (subcommand) {
    case "serve":
      return await runServeCommand(rest);
    case "bridge":
      return await runBridgeCommand(rest);
    case "prepare-workspace":
      return runPrepareWorkspaceCommand(rest);
    case "grade":
      return runGradeCommand(rest);
    default:
      process.stderr.write("usage: cli.ts <serve|bridge|prepare-workspace|grade> [options]\n");
      return 2;
  }
}

if (import.meta.main) {
  runAgentBenchCli(process.argv.slice(2))
    .then((code) => {
      if (code !== 0) {
        process.exit(code);
      }
    })
    .catch((error: unknown) => {
      const msg = error instanceof Error ? error.message : String(error);
      process.stderr.write(`agent-bench cli failed: ${msg}\n`);
      process.exit(1);
    });
}
