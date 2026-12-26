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
  createDaemonSessionBridge,
  createDebugger,
  createEditor,
  type DaemonControlTarget,
  type DaemonSessionBridgeOptions,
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
  type ExecutorSessionCloseOptions,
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
  WS_CLOSE_ABNORMAL_SESSION,
  WS_CLOSE_NORMAL,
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

import type { Readable, Writable } from "node:stream";
import { createDaemonSessionBridge, type DaemonControlTarget } from "./devtools.ts";
import {
  cleanupConfirmed,
  type ExecutionRequestMessage,
  type ExecutionResponse,
  ExecutorEngine,
  runNdjsonLoop,
} from "./execution.ts";
import { scrubSensitiveText } from "./security.ts";
import {
  connectSessionOverCdpUrl,
  connectSessionOverUnixSocket,
  type ExecutorSession,
  type ExecutorSessionCloseOptions,
  hasUnconfirmedCleanup,
  type SessionBridge,
  type UnixCdpConnectOptions,
  type UrlCdpConnectOptions,
} from "./session.ts";

export type TerminationSignal = "SIGINT" | "SIGTERM";

export interface SignalTarget {
  on(event: TerminationSignal, listener: () => void): unknown;
  off(event: TerminationSignal, listener: () => void): unknown;
}

export interface CliMainOptions {
  readonly argv?: readonly string[];
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly stdin?: Readable;
  readonly stdout?: Writable;
  readonly signalTarget?: SignalTarget;
  readonly connectUnixSocket?: (options: UnixCdpConnectOptions) => Promise<ExecutorSession>;
  readonly connectCdpUrl?: (options: UrlCdpConnectOptions) => Promise<ExecutorSession>;
  readonly runLoop?: (input: Readable, output: Writable, engine: ExecutorEngine) => Promise<void>;
}

const SIGNAL_EXIT_CODES: Readonly<Record<TerminationSignal, number>> = {
  SIGINT: 130,
  SIGTERM: 143,
};

class SignalAwareExecutorEngine extends ExecutorEngine {
  private readonly inFlightIds = new Set<string>();
  private terminatedReason: string | null = null;

  override async execute(request: ExecutionRequestMessage): Promise<ExecutionResponse> {
    if (this.terminatedReason !== null) {
      return {
        id: request.id,
        ok: false,
        output: "",
        truncated: false,
        aborted: true,
        timed_out: false,
        duration_ms: 0,
        steps: [],
        error: { name: "AbortError", message: this.terminatedReason },
      };
    }
    this.inFlightIds.add(request.id);
    try {
      return await super.execute(request);
    } finally {
      this.inFlightIds.delete(request.id);
    }
  }

  abortAll(reason: string): number {
    this.terminatedReason = reason;
    let aborted = 0;
    for (const id of Array.from(this.inFlightIds)) {
      if (this.abort(id, reason)) {
        aborted += 1;
      }
    }
    return aborted;
  }
}

function parseCliFlag(args: readonly string[], flag: string): string | undefined {
  const index = args.indexOf(flag);
  if (index === -1 || index + 1 >= args.length) {
    return undefined;
  }
  return args[index + 1];
}

function nonEmptyValue(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function resolveCliDaemonBridge(
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): SessionBridge | undefined {
  const controlSocket = nonEmptyValue(
    parseCliFlag(args, "--control-socket") ?? env.OXI_BROWSER_USE_CONTROL_SOCKET,
  );
  const sessionId = nonEmptyValue(
    parseCliFlag(args, "--session-id") ?? env.OXI_BROWSER_USE_SESSION_ID,
  );
  const recoveryDigest = nonEmptyValue(
    parseCliFlag(args, "--recovery-digest") ?? env.OXI_BROWSER_USE_RECOVERY_DIGEST,
  );

  if (controlSocket === undefined && sessionId === undefined && recoveryDigest === undefined) {
    return undefined;
  }
  if (controlSocket === undefined || sessionId === undefined || recoveryDigest === undefined) {
    throw new Error(
      "incomplete daemon session bridge configuration: --control-socket, --session-id, and --recovery-digest must all be provided together",
    );
  }

  const agentId = nonEmptyValue(parseCliFlag(args, "--agent-id") ?? env.OXI_BROWSER_USE_AGENT_ID);
  const taskId = nonEmptyValue(parseCliFlag(args, "--task-id") ?? env.OXI_BROWSER_USE_TASK_ID);
  const targetDevice = nonEmptyValue(
    parseCliFlag(args, "--target-device") ??
      parseCliFlag(args, "--device") ??
      env.OXI_BROWSER_USE_TARGET_DEVICE ??
      env.OXI_BROWSER_USE_DEVICE,
  );
  const targetBrowser = nonEmptyValue(
    parseCliFlag(args, "--target-browser") ??
      parseCliFlag(args, "--browser") ??
      env.OXI_BROWSER_USE_TARGET_BROWSER ??
      env.OXI_BROWSER_USE_BROWSER,
  );
  const targetProfile = nonEmptyValue(
    parseCliFlag(args, "--target-profile") ??
      parseCliFlag(args, "--profile") ??
      env.OXI_BROWSER_USE_TARGET_PROFILE ??
      env.OXI_BROWSER_USE_PROFILE,
  );

  let target: DaemonControlTarget | undefined;
  if (targetDevice !== undefined || targetBrowser !== undefined || targetProfile !== undefined) {
    if (targetDevice === undefined || targetBrowser === undefined || targetProfile === undefined) {
      throw new Error(
        "incomplete daemon target configuration: device, browser, and profile must all be provided together",
      );
    }
    target = {
      device: targetDevice,
      browser: targetBrowser,
      profile: targetProfile,
    };
  }

  return createDaemonSessionBridge({
    controlSocketPath: controlSocket,
    sessionId,
    recoveryDigest,
    ...(target !== undefined ? { target } : {}),
    ...(agentId !== undefined ? { agentId } : {}),
    ...(taskId !== undefined ? { taskId } : {}),
  });
}

function redactFatalErrorMessage(
  message: string,
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): string {
  let out = scrubSensitiveText(message);
  for (const secret of [
    parseCliFlag(args, "--recovery-digest"),
    env.OXI_BROWSER_USE_RECOVERY_DIGEST,
    parseCliFlag(args, "--session-token"),
    env.OXI_BROWSER_USE_SESSION_TOKEN,
  ]) {
    const trimmed = nonEmptyValue(secret);
    if (trimmed !== undefined) {
      out = out.replaceAll(trimmed, "[REDACTED]");
    }
  }
  return out;
}

function parseKeepSession(
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): boolean {
  if (args.includes("--keep-session")) {
    return true;
  }
  const raw = env.OXI_BROWSER_USE_KEEP_SESSION?.trim().toLowerCase();
  return raw === "1" || raw === "true";
}

function connectWithSignalRace(
  connectPromise: Promise<ExecutorSession>,
  signalPromise: Promise<TerminationSignal>,
  getReceivedSignal: () => TerminationSignal | null,
): Promise<
  | { readonly kind: "connected"; readonly session: ExecutorSession }
  | { readonly kind: "signal"; readonly signal: TerminationSignal }
> {
  // If a signal fires while connecting, close the session once it resolves so it never leaks.
  connectPromise.then(
    (connected) => {
      if (getReceivedSignal() !== null) {
        void connected.close({ abnormal: true, reason: "signal" }).catch(() => {});
      }
    },
    () => {},
  );
  return Promise.race([
    connectPromise.then((session) => ({ kind: "connected" as const, session })),
    signalPromise.then((signal) => ({ kind: "signal" as const, signal })),
  ]);
}

export async function runCliMain(options: CliMainOptions = {}): Promise<number> {
  const args = options.argv ?? process.argv.slice(2);
  const env = options.env ?? process.env;
  const input = options.stdin ?? process.stdin;
  const output = options.stdout ?? process.stdout;
  const signalTarget = options.signalTarget ?? process;
  const connectUnix = options.connectUnixSocket ?? connectSessionOverUnixSocket;
  const connectUrl = options.connectCdpUrl ?? connectSessionOverCdpUrl;
  const runLoop = options.runLoop ?? runNdjsonLoop;

  const cdpSocket = parseCliFlag(args, "--cdp-socket") ?? env.OXI_BROWSER_USE_CDP_SOCKET;
  const sessionToken = parseCliFlag(args, "--session-token") ?? env.OXI_BROWSER_USE_SESSION_TOKEN;
  const cdpUrl = parseCliFlag(args, "--cdp-url") ?? env.OXI_BROWSER_USE_CDP_URL;
  const artifactsDir =
    parseCliFlag(args, "--artifacts-dir") ??
    env.OXI_BROWSER_USE_ARTIFACTS_DIR ??
    env.TMPDIR ??
    "/tmp";
  const keepSession = parseKeepSession(args, env);
  const daemonBridge = resolveCliDaemonBridge(args, env);

  let session: ExecutorSession | null = null;
  let engine: SignalAwareExecutorEngine | null = null;
  let receivedSignal: TerminationSignal | null = null;
  let loopThrew = false;
  let closeFailure: unknown;
  let hasCloseFailure = false;
  let resolveSignal: ((signal: TerminationSignal) => void) | null = null;
  const signalPromise = new Promise<TerminationSignal>((resolve) => {
    resolveSignal = resolve;
  });

  let listenersAttached = false;
  const removeSignalListeners = (): void => {
    if (!listenersAttached) {
      return;
    }
    listenersAttached = false;
    signalTarget.off("SIGINT", onSigInt);
    signalTarget.off("SIGTERM", onSigTerm);
  };

  const handleSignal = (signal: TerminationSignal): void => {
    if (receivedSignal !== null) {
      return;
    }
    receivedSignal = signal;
    removeSignalListeners();
    engine?.abortAll(`terminated by ${signal}`);
    input.pause();
    resolveSignal?.(signal);
  };

  const onSigInt = (): void => handleSignal("SIGINT");
  const onSigTerm = (): void => handleSignal("SIGTERM");

  signalTarget.on("SIGINT", onSigInt);
  signalTarget.on("SIGTERM", onSigTerm);
  listenersAttached = true;

  try {
    if (cdpSocket !== undefined && sessionToken !== undefined) {
      const raced = await connectWithSignalRace(
        connectUnix({
          socketPath: cdpSocket,
          sessionToken,
          artifactsDir,
          ...(daemonBridge !== undefined ? { bridge: daemonBridge } : {}),
        }),
        signalPromise,
        () => receivedSignal,
      );
      if (raced.kind === "signal") {
        return SIGNAL_EXIT_CODES[raced.signal];
      }
      session = raced.session;
    } else if (cdpUrl !== undefined) {
      const raced = await connectWithSignalRace(
        connectUrl({
          endpointUrl: cdpUrl,
          artifactsDir,
          ...(daemonBridge !== undefined ? { bridge: daemonBridge } : {}),
        }),
        signalPromise,
        () => receivedSignal,
      );
      if (raced.kind === "signal") {
        return SIGNAL_EXIT_CODES[raced.signal];
      }
      session = raced.session;
    }

    if (receivedSignal !== null) {
      return SIGNAL_EXIT_CODES[receivedSignal];
    }

    engine = new SignalAwareExecutorEngine({ session, artifactsDir });
    let onInputError: ((error: Error) => void) | null = null;
    const inputErrorPromise = new Promise<never>((_resolve, reject) => {
      onInputError = (error: Error): void => {
        if (receivedSignal !== null) {
          return;
        }
        loopThrew = true;
        reject(error);
      };
      input.once("error", onInputError);
    });
    // Suppress unhandled rejection if loopPromise or signalPromise wins first.
    inputErrorPromise.catch(() => {});

    const loopPromise = runLoop(input, output, engine).catch((error: unknown) => {
      if (receivedSignal !== null) {
        return;
      }
      loopThrew = true;
      throw error;
    });

    try {
      await Promise.race([loopPromise, inputErrorPromise, signalPromise]);
    } finally {
      if (onInputError !== null) {
        input.off("error", onInputError);
      }
    }
  } finally {
    removeSignalListeners();
    if (session !== null) {
      // Agent-first lifecycle default: emit abnormal close code 4000 on CLI exit (normal EOF,
      // error, or signal) so the daemon immediately cleans up agent tabs, unless the caller
      // explicitly opted into --keep-session / OXI_BROWSER_USE_KEEP_SESSION=1 on a normal exit.
      const closeOptions: ExecutorSessionCloseOptions =
        receivedSignal !== null
          ? { abnormal: true, reason: "signal" }
          : loopThrew
            ? { abnormal: true, reason: "executor_error" }
            : keepSession
              ? { abnormal: false, reason: "session_kept" }
              : { abnormal: true, reason: "executor_exit" };
      try {
        if (hasUnconfirmedCleanup(session)) {
          // A scoped close has already started. Avoid an unbounded EOF wait
          // and never fall back to closing a shared browser.
          if (!session.isClosed() || !(await cleanupConfirmed(session.close().then(() => true)))) {
            closeFailure = new Error("cleanup_unconfirmed: session close not confirmed");
            hasCloseFailure = true;
          }
        } else {
          await session.close(closeOptions);
        }
      } catch (closeError) {
        if (!loopThrew && receivedSignal === null) {
          closeFailure = closeError;
          hasCloseFailure = true;
        }
      }
    }
  }

  if (receivedSignal !== null) {
    return SIGNAL_EXIT_CODES[receivedSignal];
  }
  if (hasCloseFailure) {
    throw closeFailure;
  }
  return 0;
}

if (import.meta.main) {
  runCliMain()
    .then((exitCode) => {
      if (exitCode !== 0) {
        process.exit(exitCode);
      }
    })
    .catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      const safe = redactFatalErrorMessage(message, process.argv.slice(2), process.env);
      process.stderr.write(`executor fatal error: ${safe}\n`);
      process.exit(1);
    });
}
