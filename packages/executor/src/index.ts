// SPDX-License-Identifier: Apache-2.0

export {
  type CleanHtmlOptions,
  cleanHtmlString,
  type ElementInspection,
  type FormattedLogEntry,
  type GetLatestLogsOptions,
  getCleanHTML,
  getLatestLogs,
  getPageMarkdown,
  inspect,
  type MarkdownExtractionOptions,
  type MarkdownExtractionStats,
  type PageMarkdownResult,
  renderSemanticTreeToCleanHtml,
  renderSemanticTreeToMarkdown,
  type SemanticDomNode,
  type SemanticElementNode,
  type SemanticTextNode,
  type WaitForPageLoadOptions,
  type WaitForPageLoadResult,
  waitForPageLoad,
} from "./content.ts";
export {
  createDebugger,
  createEditor,
  getCDPSession,
  getReactComponentInfo,
  getStylesForLocator,
  type HandoffOptions,
  handoff,
  type LocatorStylesResult,
  type MatchedCssRuleSummary,
  type PageDebugger,
  type PageEditor,
  type ParsedScriptInfo,
  type PausedCallFrameSummary,
  type PausedDebugState,
  type ReactComponentInfo,
  type RecordedDownload,
  type ReleasePageOptions,
  releasePage,
  type ScriptSearchMatch,
  SessionDownloads,
  type StoredBreakpoint,
  type StyleSheetInfo,
} from "./devtools.ts";
export {
  addExecutionWarning,
  type BoundedOutputOptions,
  type BoundedOutputResult,
  DEFAULT_EXECUTION_TIMEOUT_MS,
  DEFAULT_MAX_OUTPUT_CHARS,
  EXECUTOR_PROTOCOL_VERSION,
  type ExecutionAbortMessage,
  type ExecutionContext,
  type ExecutionRequestMessage,
  type ExecutionResponse,
  type ExecutionShutdownMessage,
  type ExecutionStepRecord,
  ExecutionSteps,
  type ExecutorControlMessage,
  ExecutorEngine,
  type ExecutorEngineOptions,
  executionContextStorage,
  foldConsecutiveLines,
  formatBoundedOutput,
  getExecutionContext,
  getExecutionSignal,
  getExecutionSteps,
  MAX_NDJSON_LINE_BYTES,
  runNdjsonLoop,
} from "./execution.ts";
export {
  assertSandboxedChromiumLaunch,
  buildMinimalExecutorEnv,
  FORBIDDEN_CHROMIUM_ARGS,
  MAX_UNIX_SOCKET_PATH_BYTES,
  resolveContainedArtifactPath,
  sanitizeArtifactFilename,
  scrubSensitiveText,
  validateSessionToken,
  validateUnixSocketPath,
} from "./security.ts";
export {
  type CapturedPageLog,
  chromium,
  connectSessionOverCdpUrl,
  connectSessionOverUnixSocket,
  createLocalSessionBridge,
  ExecutorSession,
  type HandoffRequest,
  type HandoffResult,
  type IsolatedBrowserHandle,
  type IsolatedLaunchOptions,
  launchIsolatedSandboxedBrowser,
  PageLogCollector,
  probeSandboxedBrowserAvailability,
  type ReleasePageRequest,
  type ReleasePageResult,
  type SessionBridge,
  type SupportedSandboxChannel,
  type UnixCdpConnectOptions,
  UnixCdpWebSocketTransport,
  type UrlCdpConnectOptions,
} from "./session.ts";
export {
  buildDomMetadataIndex,
  captureAccessibilitySnapshot,
  createSmartDiff,
  type DomNodeMeta,
  filterLinesWithContext,
  formatAccessibilitySnapshot,
  normalizeSnapshotRef,
  type RawAxNode,
  type RawAxProperty,
  type RawAxValue,
  type RawDomNode,
  refToLocator,
  type SmartDiffResult,
  type SnapshotFormatOptions,
  type SnapshotOptions,
  type SnapshotRefMap,
  type SnapshotRefTarget,
  type SnapshotResult,
  type StitchedAxFrame,
} from "./snapshot.ts";
export {
  type AccessibilityBadgePlacement,
  type BadgeCandidate,
  buildBadgeOverlayCss,
  buildCleanCaptureCss,
  type CleanScreenshotOptions,
  captureCleanScreenshot,
  computeBadgePlacements,
  intersectRects,
  type LabeledScreenshotOptions,
  type LabeledScreenshotResult,
  type Rect,
  readPngDimensions,
  type ScreenshotCaptureResult,
  screenshotWithAccessibilityLabels,
  type ViewportMetrics,
} from "./visual.ts";

import { ExecutorEngine, runNdjsonLoop } from "./execution.ts";
import { connectSessionOverCdpUrl, connectSessionOverUnixSocket } from "./session.ts";

function parseCliFlag(args: readonly string[], flag: string): string | undefined {
  const index = args.indexOf(flag);
  if (index === -1 || index + 1 >= args.length) {
    return undefined;
  }
  return args[index + 1];
}

async function runCliMain(): Promise<void> {
  const args = process.argv.slice(2);
  const cdpSocket = parseCliFlag(args, "--cdp-socket") ?? process.env.OXI_BROWSER_USE_CDP_SOCKET;
  const sessionToken =
    parseCliFlag(args, "--session-token") ?? process.env.OXI_BROWSER_USE_SESSION_TOKEN;
  const cdpUrl = parseCliFlag(args, "--cdp-url") ?? process.env.OXI_BROWSER_USE_CDP_URL;
  const artifactsDir =
    parseCliFlag(args, "--artifacts-dir") ??
    process.env.OXI_BROWSER_USE_ARTIFACTS_DIR ??
    process.env.TMPDIR ??
    "/tmp";

  let session = null;
  if (cdpSocket !== undefined && sessionToken !== undefined) {
    session = await connectSessionOverUnixSocket({
      socketPath: cdpSocket,
      sessionToken,
      artifactsDir,
    });
  } else if (cdpUrl !== undefined) {
    session = await connectSessionOverCdpUrl({
      endpointUrl: cdpUrl,
      artifactsDir,
    });
  }

  const engine = new ExecutorEngine({ session, artifactsDir });
  try {
    await runNdjsonLoop(process.stdin, process.stdout, engine);
  } finally {
    if (session !== null) {
      await session.close();
    }
  }
}

if (import.meta.main) {
  runCliMain().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`executor fatal error: ${message}\n`);
    process.exit(1);
  });
}
