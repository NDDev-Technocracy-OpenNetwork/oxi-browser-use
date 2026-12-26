// SPDX-License-Identifier: Apache-2.0

import { AsyncLocalStorage } from "node:async_hooks";
import type { Readable, Writable } from "node:stream";
import { inspect as utilInspect, types as utilTypes } from "node:util";
import {
  getCleanHTML,
  getLatestLogs,
  getPageMarkdown,
  inspect,
  waitForPageLoad,
} from "./content.ts";
import {
  DEFAULT_EXECUTION_TIMEOUT_MS,
  DEFAULT_MAX_OUTPUT_CHARS,
  EXECUTOR_PROTOCOL_VERSION,
  type ExecutionAbortMessage,
  type ExecutionErrorDetail,
  type ExecutionRequestMessage,
  type ExecutionResponse,
  type ExecutionShutdownMessage,
  type ExecutionStepRecord,
  type ExecutionStepStatus,
  type ExecutorControlMessage,
  type ExecutorReadyMessage,
  MAX_NDJSON_LINE_BYTES,
} from "./contract.generated.ts";
import {
  createExecutionDebugger,
  createExecutionEditor,
  getCDPSession,
  getReactComponentInfo,
  getStylesForLocator,
  handoff,
  releasePage,
  SessionDownloads,
} from "./devtools.ts";
import { resolveContainedArtifactPath, scrubSensitiveText } from "./security.ts";
import { type ExecutorSession, hasUnconfirmedCleanup, retireAfterAbort } from "./session.ts";
import { captureAccessibilitySnapshot, refToLocator, type SnapshotRefMap } from "./snapshot.ts";
import { captureCleanScreenshot, screenshotWithAccessibilityLabels } from "./visual.ts";

export {
  DEFAULT_EXECUTION_TIMEOUT_MS,
  DEFAULT_MAX_OUTPUT_CHARS,
  EXECUTOR_PROTOCOL_VERSION,
  type ExecutionAbortMessage,
  type ExecutionErrorDetail,
  type ExecutionRequestMessage,
  type ExecutionResponse,
  type ExecutionShutdownMessage,
  type ExecutionStepRecord,
  type ExecutionStepStatus,
  type ExecutorControlMessage,
  type ExecutorReadyMessage,
  MAX_NDJSON_LINE_BYTES,
};

function toAbortError(reason: unknown): Error {
  if (reason instanceof Error) {
    return reason;
  }
  const err = new Error(typeof reason === "string" ? reason : "execution aborted");
  err.name = "AbortError";
  return err;
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw toAbortError(signal.reason);
  }
}

async function raceWithAbort<T>(
  signal: AbortSignal,
  operation: () => Promise<T>,
  recordAbort?: (error: Error) => void,
): Promise<T> {
  throwIfAborted(signal);
  let onAbort: (() => void) | undefined;
  const abortPromise = new Promise<never>((_resolve, reject) => {
    onAbort = (): void => {
      const error = toAbortError(signal.reason);
      reject(error);
      recordAbort?.(error);
    };
    if (signal.aborted) {
      onAbort();
    } else {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
  const opPromise = Promise.resolve().then(operation);
  // Suppress late rejections if the abort signal wins the race first.
  opPromise.catch(() => {});
  try {
    return await Promise.race([opPromise, abortPromise]);
  } finally {
    if (onAbort !== undefined) {
      signal.removeEventListener("abort", onAbort);
    }
  }
}

/**
 * Per-execution step timing tracker recording high-resolution timings across helper calls.
 */
export class ExecutionSteps {
  private readonly epochMs: number;
  private readonly items: ExecutionStepRecord[] = [];

  constructor(epochMs = performance.now()) {
    this.epochMs = epochMs;
  }

  async step<T>(name: string, fn: () => Promise<T> | T): Promise<T> {
    const start = performance.now();
    const offset = Math.round((start - this.epochMs) * 100) / 100;
    const ctx = getExecutionContext();
    const signal = ctx?.abortController.signal;
    let recorded = false;
    const record = (status: ExecutionStepStatus, error?: string) => {
      if (recorded || ctx?.settled) return;
      recorded = true;
      this.items.push({
        name,
        startedOffsetMs: offset,
        durationMs: Math.round((performance.now() - start) * 100) / 100,
        status,
        ...(error !== undefined ? { error: scrubSensitiveText(error) } : {}),
      });
    };
    try {
      throwIfAborted(signal);
      // The execution can settle before the rejected step resumes. Record cancellation
      // in the abort listener so the response includes the step exactly once.
      const value =
        signal === undefined
          ? await fn()
          : await raceWithAbort(
              signal,
              async () => await fn(),
              (error) => record("aborted", error.message),
            );
      record("ok");
      return value;
    } catch (error) {
      const isAbort = signal?.aborted || (error instanceof Error && error.name === "AbortError");
      record(isAbort ? "aborted" : "error", error instanceof Error ? error.message : String(error));
      throw error;
    }
  }

  mark(
    name: string,
    durationMs = 0,
    status: "ok" | "error" | "aborted" = "ok",
    error?: string,
  ): void {
    this.items.push({
      name,
      startedOffsetMs: Math.round((performance.now() - this.epochMs) * 100) / 100,
      durationMs: Math.round(durationMs * 100) / 100,
      status,
      ...(error !== undefined ? { error: scrubSensitiveText(error) } : {}),
    });
  }

  records(): readonly ExecutionStepRecord[] {
    return this.items;
  }

  summary(): string {
    return this.items.map((item) => `${item.name}:${item.durationMs}ms(${item.status})`).join(", ");
  }
}

export interface ExecutionContext {
  readonly executionId: string;
  readonly abortController: AbortController;
  readonly startedAtMs: number;
  readonly timeoutMs: number;
  readonly steps: ExecutionSteps;
  readonly consoleLines: string[];
  readonly warnings: string[];
  settled: boolean;
}

export const executionContextStorage = new AsyncLocalStorage<ExecutionContext>();

export function getExecutionContext(): ExecutionContext | undefined {
  return executionContextStorage.getStore();
}

export function getExecutionSignal(): AbortSignal | undefined {
  return executionContextStorage.getStore()?.abortController.signal;
}

export function getExecutionSteps(): ExecutionSteps | undefined {
  return executionContextStorage.getStore()?.steps;
}

export function addExecutionWarning(message: string): void {
  const ctx = executionContextStorage.getStore();
  if (ctx !== undefined && !ctx.settled) {
    ctx.warnings.push(scrubSensitiveText(message));
  }
}

function createLogSnapshot(
  logs: ExecutorSession["logs"],
  opts?: Parameters<typeof getLatestLogs>[1],
) {
  const snapshot = getLatestLogs(logs, opts);
  // A snapshot can outlive its creator in state. Only share a refresh within one execution.
  const refreshes = new WeakMap<ExecutionContext, Promise<typeof snapshot>>();
  const refresh = async (signal?: AbortSignal) => {
    throwIfAborted(signal);
    await logs.flushPendingBodies(250);
    throwIfAborted(signal);
    return getLatestLogs(logs, opts);
  };
  const refreshForConsumer = () => {
    const consumer = getExecutionContext();
    if (!consumer) return refresh();
    const signal = consumer.abortController.signal;
    const cached = refreshes.get(consumer);
    if (cached) return signal.aborted ? Promise.reject(toAbortError(signal.reason)) : cached;
    const pending = consumer.steps.step("getLatestLogs", () => refresh(signal));
    refreshes.set(consumer, pending);
    return pending;
  };
  return new Proxy(snapshot, {
    get(target, key, receiver) {
      if (key !== "then" && key !== "catch" && key !== "finally") {
        return Reflect.get(target, key, receiver);
      }
      return (...args: unknown[]) => {
        const refreshed = refreshForConsumer();
        return Reflect.apply(refreshed[key], refreshed, args);
      };
    },
  });
}

/**
 * Fold consecutive identical lines into `<line> (xN)` when repeated back-to-back.
 */
export function foldConsecutiveLines(lines: readonly string[]): string[] {
  const folded: string[] = [];
  let index = 0;
  while (index < lines.length) {
    const current = lines[index];
    if (current === undefined) {
      index += 1;
      continue;
    }
    let count = 1;
    while (index + count < lines.length && lines[index + count] === current) {
      count += 1;
    }
    folded.push(count > 1 ? `${current} (x${count})` : current);
    index += count;
  }
  return folded;
}

export interface BoundedOutputOptions {
  readonly primaryOutput?: string;
  readonly consoleLines?: readonly string[];
  readonly warnings?: readonly string[];
  readonly maxChars?: number;
  readonly reservedWarningChars?: number;
  readonly reservedLogChars?: number;
}

export interface BoundedOutputResult {
  readonly output: string;
  readonly truncated: boolean;
  readonly omittedChars: number;
}

function truncateSection(
  text: string,
  budget: number,
): { readonly text: string; readonly omitted: number } {
  if (budget <= 0) {
    return { text: "", omitted: text.length };
  }
  if (text.length <= budget) {
    return { text, omitted: 0 };
  }
  const suffix = `... [truncated ${text.length - budget} chars]`;
  if (budget <= suffix.length + 4) {
    const sliced = text.slice(0, budget);
    return { text: sliced, omitted: text.length - sliced.length };
  }
  const keep = budget - suffix.length;
  const omitted = text.length - keep;
  const exactSuffix = `... [truncated ${omitted} chars]`;
  const finalKeep = Math.max(0, budget - exactSuffix.length);
  return {
    text: `${text.slice(0, finalKeep)}${exactSuffix}`,
    omitted: text.length - finalKeep,
  };
}

/**
 * Assemble execution output capped strictly at `maxChars` (default `10_000`), folding consecutive
 * console/warning lines into `(xN)` and reserving explicit warning and console-log budgets so
 * large return payloads never starve diagnostic warnings or console output.
 */
export function formatBoundedOutput(options: BoundedOutputOptions): BoundedOutputResult {
  const maxChars = Math.max(64, options.maxChars ?? DEFAULT_MAX_OUTPUT_CHARS);
  const rawPrimary = scrubSensitiveText(options.primaryOutput ?? "");
  const foldedLogs = foldConsecutiveLines(
    (options.consoleLines ?? []).map((line) => scrubSensitiveText(line)),
  );
  const foldedWarnings = foldConsecutiveLines(
    (options.warnings ?? []).map((line) => scrubSensitiveText(line)),
  );

  const logsBody = foldedLogs.length > 0 ? `[console]\n${foldedLogs.join("\n")}` : "";
  const warningsBody = foldedWarnings.length > 0 ? `[warnings]\n${foldedWarnings.join("\n")}` : "";

  const defaultWarnReserve = Math.min(1_500, Math.floor(maxChars * 0.2));
  const defaultLogReserve = Math.min(2_500, Math.floor(maxChars * 0.25));
  const warnReserve = Math.min(options.reservedWarningChars ?? defaultWarnReserve, maxChars);
  const logReserve = Math.min(options.reservedLogChars ?? defaultLogReserve, maxChars);

  const sepCount =
    (rawPrimary.length > 0 ? 1 : 0) +
    (logsBody.length > 0 ? 1 : 0) +
    (warningsBody.length > 0 ? 1 : 0) -
    1;
  const separatorOverhead = Math.max(0, sepCount) * 2; // "\n\n" between present sections
  const usableBudget = Math.max(0, maxChars - separatorOverhead);

  // Reserve guaranteed minimums for warnings and logs first, donating unused reserve back.
  const warnCap = warningsBody.length > 0 ? Math.min(warningsBody.length, warnReserve) : 0;
  const logCap = logsBody.length > 0 ? Math.min(logsBody.length, logReserve) : 0;
  let remaining = Math.max(0, usableBudget - warnCap - logCap);

  // Allocate primary output from remaining budget.
  const primaryCap = Math.min(rawPrimary.length, remaining);
  remaining -= primaryCap;

  // If primary didn't use all remaining budget, expand logs then warnings.
  const extraLog = Math.min(Math.max(0, logsBody.length - logCap), remaining);
  const finalLogCap = logCap + extraLog;
  remaining -= extraLog;

  const extraWarn = Math.min(Math.max(0, warningsBody.length - warnCap), remaining);
  const finalWarnCap = warnCap + extraWarn;

  const parts: string[] = [];
  let omittedChars = 0;

  if (rawPrimary.length > 0) {
    const res = truncateSection(rawPrimary, primaryCap);
    if (res.text.length > 0) {
      parts.push(res.text);
    }
    omittedChars += res.omitted;
  }
  if (logsBody.length > 0) {
    const res = truncateSection(logsBody, finalLogCap);
    if (res.text.length > 0) {
      parts.push(res.text);
    }
    omittedChars += res.omitted;
  }
  if (warningsBody.length > 0) {
    const res = truncateSection(warningsBody, finalWarnCap);
    if (res.text.length > 0) {
      parts.push(res.text);
    }
    omittedChars += res.omitted;
  }

  let output = parts.join("\n\n");
  if (output.length > maxChars) {
    const overflow = output.length - maxChars;
    output = output.slice(0, maxChars);
    omittedChars += overflow;
  }

  return {
    output,
    truncated: omittedChars > 0,
    omittedChars,
  };
}

function compactBytes(value: unknown): unknown {
  return value instanceof Uint8Array ? `[Buffer ${value.byteLength} bytes]` : value;
}

function createOutputReplacer() {
  // JSON calls toJSON before its replacer, which would expand nested Buffers into byte arrays.
  // Forward each property lazily so we see the original value once, in JSON traversal order.
  const views = new WeakMap<object, object>();
  return (_key: string, value: unknown): unknown => {
    if (value === null || typeof value !== "object") return value;
    if (ArrayBuffer.isView(value)) return compactBytes(value);
    if (utilTypes.isBoxedPrimitive(value)) return value;
    const cached = views.get(value);
    if (cached !== undefined) return cached;

    let source = value;
    if (value instanceof Map) source = Object.fromEntries(value.entries());
    if (value instanceof Set) source = Array.from(value.values());
    if (Array.isArray(source)) {
      // JSON reads array indices by length, including holes and non-enumerable indices.
      const array = new Proxy([], {
        get: (_, key) => compactBytes(Reflect.get(source, key)),
      });
      views.set(value, array);
      return array;
    }
    const view: object = Object.create(null);
    views.set(value, view);
    for (const key of Object.keys(source)) {
      Object.defineProperty(view, key, {
        enumerable: true,
        get: () => compactBytes(Reflect.get(source, key)),
      });
    }
    return view;
  };
}

export function serializeValueForOutput(value: unknown): string {
  if (value === undefined) {
    return "";
  }
  if (typeof value === "string") {
    return value;
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return `[Buffer ${value.byteLength} bytes]`;
  }
  try {
    const serialized = JSON.stringify(value, createOutputReplacer(), 2);
    return typeof serialized === "string" ? serialized : String(value);
  } catch {
    return utilInspect(value, { depth: 4, maxArrayLength: 100, colors: false });
  }
}

function formatConsoleArgs(args: readonly unknown[]): string {
  return args
    .map((arg) =>
      typeof arg === "string"
        ? arg
        : utilInspect(arg, { depth: 3, breakLength: 100, colors: false }),
    )
    .join(" ");
}

/** One local grace period for the whole batch, separate from the request timeout. */
export async function cleanupConfirmed(work: Promise<boolean>): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work.catch(() => false),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), 250);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export interface ExecutorEngineOptions {
  /** Optional connected browser session; may be null in pure unit-test execution mode. */
  readonly session?: ExecutorSession | null;
  /** Contained artifact root used when `session` is null. */
  readonly artifactsDir?: string;
  /** Persistent state object (defaults to `session.state` or a fresh object). */
  readonly state?: Record<string, unknown>;
  /** Maximum output characters per execution (default `10_000`). */
  readonly maxOutputChars?: number;
  /** Default execution timeout in ms (default `30_000`). */
  readonly defaultTimeoutMs?: number;
}

/**
 * Isolated execution runtime running user automation snippets with `AsyncLocalStorage` scoping,
 * non-destructive timeout/abort preservation of `state`, step timings, and bounded output folding.
 *
 * ## Single-Event-Loop Containment Boundary
 * Snippets run inside the executor's JavaScript event loop so persistent `state` survives across
 * turns and cooperative cancellation via `AbortSignal` can interrupt async Playwright/CDP helpers
 * promptly without tearing down the browser session. Because JavaScript executes on a single
 * event-loop thread, a non-yielding synchronous loop (for example `while (true) {}`) blocks timers
 * and out-of-band `abort` messages until it yields; hard containment of non-yielding CPU loops
 * requires out-of-process supervision (terminating and respawning the isolated executor subprocess).
 */
export class ExecutorEngine {
  readonly session: ExecutorSession | null;
  readonly state: Record<string, unknown>;
  readonly artifactsDir: string;
  readonly downloads: SessionDownloads | null;
  private readonly maxOutputChars: number;
  private readonly defaultTimeoutMs: number;
  private readonly activeContexts = new Map<string, ExecutionContext>();
  private readonly abortCleanups = new WeakMap<ExecutionContext, Set<() => Promise<void>>>();
  private lastSnapshotText: string | undefined;
  private lastSnapshotRefs: SnapshotRefMap = new Map();

  constructor(options: ExecutorEngineOptions = {}) {
    this.session = options.session ?? null;
    this.state = options.state ?? this.session?.state ?? {};
    this.artifactsDir = options.artifactsDir ?? this.session?.artifactsDir ?? process.cwd();
    this.downloads = this.session !== null ? new SessionDownloads(this.session.downloadsDir) : null;
    this.maxOutputChars = options.maxOutputChars ?? DEFAULT_MAX_OUTPUT_CHARS;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_EXECUTION_TIMEOUT_MS;
  }

  private registerAbortCleanup(ctx: ExecutionContext, cleanup: () => Promise<void>): () => void {
    let set = this.abortCleanups.get(ctx);
    if (set === undefined) {
      set = new Set();
      this.abortCleanups.set(ctx, set);
    }
    set.add(cleanup);
    return (): void => {
      set.delete(cleanup);
    };
  }

  private async managedHelper<T extends { dispose(): Promise<void> }>(
    ctx: ExecutionContext,
    create: (onDisposeFailure: () => void) => Promise<T>,
  ): Promise<T> {
    const signal = ctx.abortController.signal;
    throwIfAborted(signal);
    let failed = false;
    const ready = create(() => {
      failed = true;
    });
    // Register before awaiting creation. Abort and explicit dispose share one operation.
    let disposal: Promise<void> | undefined;
    const dispose = () => (disposal ??= ready.then((helper) => helper.dispose()));
    const unregister = this.registerAbortCleanup(ctx, async () => {
      await dispose();
      if (failed) throw new Error("cleanup_unconfirmed");
    });
    const helper = await raceWithAbort(signal, () => ready);
    return {
      ...helper,
      async dispose(): Promise<void> {
        await dispose();
        if (!failed) unregister();
      },
    };
  }

  private async runAbortCleanups(ctx: ExecutionContext): Promise<boolean> {
    const set = this.abortCleanups.get(ctx);
    if (set === undefined || set.size === 0) {
      return true;
    }
    const pending = Array.from(set);
    set.clear();
    const drain = Promise.allSettled(pending.map((cleanup) => cleanup())).then((results) =>
      results.every((result) => result.status === "fulfilled"),
    );
    if (await cleanupConfirmed(drain)) return true;
    if (this.session !== null) retireAfterAbort(this.session, drain);
    return false;
  }

  /**
   * Non-destructively abort an in-flight execution by ID without destroying `state`.
   *
   * Aborts the execution's `AbortSignal` so cooperative async helpers reject promptly and any
   * per-execution CDP helpers begin disposal. Unconfirmed cleanup prevents reuse. Cannot preempt a
   * non-yielding synchronous CPU loop inside the same JS event loop.
   */
  abort(executionId: string, reason = "aborted by caller"): boolean {
    const ctx = this.activeContexts.get(executionId);
    if (ctx === undefined || ctx.settled) {
      return false;
    }
    const err = new Error(reason);
    err.name = "AbortError";
    ctx.abortController.abort(err);
    return true;
  }

  /**
   * Execute a single user automation snippet under cooperative timeout and abort control.
   *
   * Async helpers bound into the execution scope observe `ctx.abortController.signal` and stop
   * promptly on abort/timeout, detaching per-execution CDP helpers while preserving `state`.
   * Non-yielding synchronous loops are bounded only by external subprocess supervision.
   */
  async execute(request: ExecutionRequestMessage): Promise<ExecutionResponse> {
    if (hasUnconfirmedCleanup(this.session)) {
      return {
        id: request.id,
        ok: false,
        output: "",
        truncated: false,
        aborted: true,
        timed_out: false,
        duration_ms: 0,
        steps: [],
        error: { name: "AbortError", message: "cleanup_unconfirmed: session unavailable" },
      };
    }
    const startedAtMs = performance.now();
    const timeoutMs = Math.max(1, request.timeout_ms ?? this.defaultTimeoutMs);
    const abortController = new AbortController();
    const steps = new ExecutionSteps(startedAtMs);
    const ctx: ExecutionContext = {
      executionId: request.id,
      abortController,
      startedAtMs,
      timeoutMs,
      steps,
      consoleLines: [],
      warnings: [],
      settled: false,
    };

    this.activeContexts.set(request.id, ctx);

    let timedOut = false;
    const timer = setTimeout(() => {
      if (!ctx.settled) {
        timedOut = true;
        const err = new Error(`execution timed out after ${timeoutMs}ms`);
        err.name = "AbortError";
        abortController.abort(err);
      }
    }, timeoutMs);

    try {
      return await executionContextStorage.run(ctx, async () => {
        const scope = await this.buildExecutionScope(ctx);
        const paramNames = Object.keys(scope);
        const paramValues = Object.values(scope);

        const AsyncFunctionCtor = Object.getPrototypeOf(async () => {}).constructor as new (
          ...args: string[]
        ) => (...values: unknown[]) => Promise<unknown>;

        const fn = new AsyncFunctionCtor(...paramNames, request.code);

        let onAbort: (() => void) | undefined;
        const abortPromise = new Promise<never>((_resolve, reject) => {
          onAbort = (): void => {
            reject(toAbortError(abortController.signal.reason));
          };
          if (abortController.signal.aborted) {
            onAbort();
          } else {
            abortController.signal.addEventListener("abort", onAbort, { once: true });
          }
        });

        // Prevent unhandled rejection if user snippet rejects after abort race settles.
        // Note: if user code enters a synchronous infinite loop, this single-thread event loop
        // cannot resume until the outer host supervisor terminates the executor subprocess.
        const snippetPromise = Promise.resolve().then(() => fn(...paramValues));
        snippetPromise.catch(() => {});

        try {
          const returnValue = await Promise.race([snippetPromise, abortPromise]);
          ctx.settled = true;
          const bounded = formatBoundedOutput({
            primaryOutput: serializeValueForOutput(returnValue),
            consoleLines: ctx.consoleLines,
            warnings: ctx.warnings,
            maxChars: this.maxOutputChars,
          });
          return {
            id: request.id,
            ok: true,
            output: bounded.output,
            truncated: bounded.truncated,
            aborted: false,
            timed_out: false,
            duration_ms: Math.round((performance.now() - startedAtMs) * 100) / 100,
            steps: ctx.steps.records(),
          };
        } catch (error) {
          ctx.settled = true;
          const isAbort =
            timedOut ||
            abortController.signal.aborted ||
            (error instanceof Error && error.name === "AbortError");
          const confirmed = !isAbort || (await this.runAbortCleanups(ctx));
          if (timedOut && confirmed) {
            ctx.warnings.push(
              `Execution timed out after ${timeoutMs}ms; persistent state preserved.`,
            );
          }
          const errObj = error instanceof Error ? error : new Error(String(error));
          const bounded = formatBoundedOutput({
            primaryOutput: "",
            consoleLines: ctx.consoleLines,
            warnings: ctx.warnings,
            maxChars: this.maxOutputChars,
          });
          return {
            id: request.id,
            ok: false,
            output: bounded.output,
            truncated: bounded.truncated,
            aborted: isAbort,
            timed_out: timedOut,
            duration_ms: Math.round((performance.now() - startedAtMs) * 100) / 100,
            steps: ctx.steps.records(),
            error: {
              name: errObj.name,
              message: confirmed
                ? scrubSensitiveText(errObj.message)
                : "cleanup_unconfirmed: helper disposal not confirmed, session unavailable",
              ...(confirmed && errObj.stack !== undefined
                ? { stack: scrubSensitiveText(errObj.stack).slice(0, 1_500) }
                : {}),
            },
          };
        } finally {
          if (onAbort !== undefined) {
            abortController.signal.removeEventListener("abort", onAbort);
          }
        }
      });
    } finally {
      clearTimeout(timer);
      ctx.settled = true;
      this.activeContexts.delete(request.id);
    }
  }

  private async buildExecutionScope(ctx: ExecutionContext): Promise<Record<string, unknown>> {
    const recordConsole = (prefix: string, args: readonly unknown[]): void => {
      const active = executionContextStorage.getStore() ?? ctx;
      if (active.settled) {
        return;
      }
      const line = `${prefix}${formatConsoleArgs(args)}`;
      if (prefix === "[warn] ") {
        active.warnings.push(scrubSensitiveText(formatConsoleArgs(args)));
      } else {
        active.consoleLines.push(scrubSensitiveText(line));
      }
    };

    const scopedConsole = {
      log: (...args: unknown[]) => recordConsole("", args),
      info: (...args: unknown[]) => recordConsole("[info] ", args),
      debug: (...args: unknown[]) => recordConsole("[debug] ", args),
      warn: (...args: unknown[]) => recordConsole("[warn] ", args),
      error: (...args: unknown[]) => recordConsole("[error] ", args),
    };

    const session = this.session;
    const page = session !== null ? await session.ensurePage() : null;
    if (session !== null && page !== null && this.downloads !== null) {
      await this.downloads.attachPage(page, session.cdpSessions);
    }

    const requirePage = (): NonNullable<typeof page> => {
      if (page === null) {
        throw new Error("no browser page attached to this executor session");
      }
      return page;
    };

    const requireSession = (): ExecutorSession => {
      if (session === null) {
        throw new Error("no browser session attached to this executor");
      }
      return session;
    };

    return {
      page,
      context: session?.context ?? null,
      browser: session?.browser ?? null,
      state: this.state,
      console: scopedConsole,
      signal: ctx.abortController.signal,
      steps: ctx.steps,
      warn: (message: string) => addExecutionWarning(message),
      resolveArtifactPath: (relPath: string) =>
        resolveContainedArtifactPath(this.artifactsDir, relPath),
      snapshot: async (
        opts?: Parameters<typeof captureAccessibilitySnapshot>[1] & { readonly diff?: boolean },
      ) =>
        ctx.steps.step("snapshot", async () => {
          const p = requirePage();
          const useDiff = opts?.diff === true && this.lastSnapshotText !== undefined;
          const res = await captureAccessibilitySnapshot(p, {
            ...opts,
            ...(useDiff && this.lastSnapshotText !== undefined
              ? { previousSnapshot: this.lastSnapshotText }
              : {}),
            ...(session !== null ? { cdpSessions: session.cdpSessions } : {}),
            signal: ctx.abortController.signal,
          });
          this.lastSnapshotText = res.fullText;
          this.lastSnapshotRefs = res.refs;
          return res;
        }),
      refToLocator: (ref: string, refMap?: SnapshotRefMap) =>
        refToLocator(requirePage(), ref, refMap ?? this.lastSnapshotRefs),
      captureCleanScreenshot: async (opts?: Parameters<typeof captureCleanScreenshot>[1]) =>
        ctx.steps.step("captureCleanScreenshot", async () =>
          captureCleanScreenshot(requirePage(), {
            ...opts,
            artifactsDir: this.artifactsDir,
            ...(session !== null ? { cdpSessions: session.cdpSessions } : {}),
            signal: ctx.abortController.signal,
          }),
        ),
      screenshotWithAccessibilityLabels: async (
        opts?: Parameters<typeof screenshotWithAccessibilityLabels>[1],
      ) =>
        ctx.steps.step("screenshotWithAccessibilityLabels", async () => {
          const res = await screenshotWithAccessibilityLabels(requirePage(), {
            ...opts,
            artifactsDir: this.artifactsDir,
            ...(session !== null ? { cdpSessions: session.cdpSessions } : {}),
            signal: ctx.abortController.signal,
          });
          this.lastSnapshotText = res.snapshot.fullText;
          this.lastSnapshotRefs = res.snapshot.refs;
          return res;
        }),
      getCleanHTML: async (opts?: Parameters<typeof getCleanHTML>[1]) =>
        ctx.steps.step("getCleanHTML", async () => {
          throwIfAborted(ctx.abortController.signal);
          return await getCleanHTML(requirePage(), opts);
        }),
      getPageMarkdown: async (opts?: Parameters<typeof getPageMarkdown>[1]) =>
        ctx.steps.step("getPageMarkdown", async () => {
          throwIfAborted(ctx.abortController.signal);
          return await getPageMarkdown(requirePage(), opts);
        }),
      inspect: async (target: Parameters<typeof inspect>[1], refMap?: SnapshotRefMap) =>
        ctx.steps.step("inspect", async () => {
          throwIfAborted(ctx.abortController.signal);
          return await inspect(requirePage(), target, refMap ?? this.lastSnapshotRefs);
        }),
      waitForPageLoad: async (opts?: Parameters<typeof waitForPageLoad>[1]) =>
        ctx.steps.step("waitForPageLoad", async () => {
          const res = await waitForPageLoad(requirePage(), {
            ...opts,
            signal: ctx.abortController.signal,
          });
          await session?.logs.flushPendingBodies(250);
          return res;
        }),
      getLatestLogs: (opts?: Parameters<typeof getLatestLogs>[1]) => {
        throwIfAborted(ctx.abortController.signal);
        return createLogSnapshot(requireSession().logs, opts);
      },
      getCDPSession: async () =>
        raceWithAbort(ctx.abortController.signal, async () =>
          getCDPSession(requirePage(), session?.cdpSessions),
        ),
      createDebugger: () =>
        this.managedHelper(ctx, (onDisposeFailure) =>
          createExecutionDebugger(requirePage(), {
            cdpSessions: requireSession().cdpSessions,
            onDisposeFailure,
            signal: ctx.abortController.signal,
          }),
        ),
      createEditor: () =>
        this.managedHelper(ctx, () =>
          createExecutionEditor(requirePage(), {
            cdpSessions: requireSession().cdpSessions,
            signal: ctx.abortController.signal,
          }),
        ),
      getStylesForLocator: async (target: Parameters<typeof getStylesForLocator>[1]) =>
        ctx.steps.step("getStylesForLocator", async () => {
          throwIfAborted(ctx.abortController.signal);
          return await getStylesForLocator(requirePage(), target, {
            ...(session !== null ? { cdpSessions: session.cdpSessions } : {}),
            refMap: this.lastSnapshotRefs,
          });
        }),
      getReactComponentInfo: async (target: Parameters<typeof getReactComponentInfo>[1]) =>
        ctx.steps.step("getReactComponentInfo", async () => {
          throwIfAborted(ctx.abortController.signal);
          return await getReactComponentInfo(requirePage(), target, {
            refMap: this.lastSnapshotRefs,
          });
        }),
      downloads: this.downloads,
      releasePage: async (opts?: Parameters<typeof releasePage>[1]) =>
        ctx.steps.step("releasePage", async () => {
          throwIfAborted(ctx.abortController.signal);
          return await releasePage(requireSession(), opts);
        }),
      handoff: async (opts: Parameters<typeof handoff>[1]) =>
        ctx.steps.step("handoff", async () => {
          throwIfAborted(ctx.abortController.signal);
          return await handoff(requireSession(), opts);
        }),
    };
  }
}

function parseControlMessage(line: string): ExecutorControlMessage {
  const parsed: unknown = JSON.parse(line);
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("NDJSON control message must be a JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.shutdown === true) {
    return { shutdown: true };
  }
  if (typeof obj.abort === "string" && obj.abort.length > 0) {
    return { abort: obj.abort };
  }
  if (typeof obj.id === "string" && obj.id.length > 0 && typeof obj.code === "string") {
    const timeoutMs =
      typeof obj.timeout_ms === "number" && Number.isFinite(obj.timeout_ms)
        ? obj.timeout_ms
        : undefined;
    return {
      id: obj.id,
      code: obj.code,
      ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
    };
  }
  throw new Error(
    'NDJSON message must be {"id","code","timeout_ms"?}, {"abort":id}, or {"shutdown":true}',
  );
}

/**
 * Run the newline-delimited JSON execution loop:
 * - Emits `{"ready":true,"protocol_version":1}\n` on startup.
 * - Accepts `{"id","code","timeout_ms"?}` requests (queued in FIFO order) while
 *   honoring out-of-band `{"abort":id}` messages immediately against active or queued jobs.
 * - Writes one JSON line per execution response.
 */
export async function runNdjsonLoop(
  input: Readable,
  output: Writable,
  engine: ExecutorEngine,
): Promise<void> {
  const writeJsonLine = (payload: object): void => {
    output.write(`${JSON.stringify(payload)}\n`);
  };

  writeJsonLine({
    ready: true,
    protocol_version: EXECUTOR_PROTOCOL_VERSION,
  } satisfies ExecutorReadyMessage);

  const pendingQueue: ExecutionRequestMessage[] = [];
  const abortedPendingIds = new Set<string>();
  let running = false;
  let shuttingDown = false;
  let inputEnded = false;

  let resolveDone: (() => void) | null = null;
  const donePromise = new Promise<void>((resolve) => {
    resolveDone = resolve;
  });

  const maybeFinish = (): void => {
    if (!running && pendingQueue.length === 0 && (inputEnded || shuttingDown)) {
      resolveDone?.();
    }
  };

  const pumpQueue = async (): Promise<void> => {
    if (running) {
      return;
    }
    running = true;
    try {
      while (pendingQueue.length > 0) {
        const next = pendingQueue.shift();
        if (next === undefined) {
          break;
        }
        if (abortedPendingIds.delete(next.id)) {
          writeJsonLine({
            id: next.id,
            ok: false,
            output: "",
            truncated: false,
            aborted: true,
            timed_out: false,
            duration_ms: 0,
            steps: [],
            error: { name: "AbortError", message: "aborted before execution started" },
          } satisfies ExecutionResponse);
          continue;
        }
        const response = await engine.execute(next);
        writeJsonLine(response);
      }
    } finally {
      running = false;
      maybeFinish();
    }
  };

  let buffer = "";

  const processLine = (rawLine: string): void => {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) {
      return;
    }
    if (Buffer.byteLength(trimmed, "utf8") > MAX_NDJSON_LINE_BYTES) {
      writeJsonLine({
        id: "unknown",
        ok: false,
        output: "",
        truncated: false,
        aborted: false,
        timed_out: false,
        duration_ms: 0,
        steps: [],
        error: { name: "RangeError", message: "NDJSON line exceeds maximum allowed size" },
      } satisfies ExecutionResponse);
      return;
    }
    try {
      const msg = parseControlMessage(trimmed);
      if ("shutdown" in msg) {
        shuttingDown = true;
        input.pause();
        maybeFinish();
        return;
      }
      if ("abort" in msg) {
        const abortedActive = engine.abort(msg.abort);
        if (!abortedActive) {
          abortedPendingIds.add(msg.abort);
        }
        return;
      }
      if (!shuttingDown) {
        pendingQueue.push(msg);
        void pumpQueue();
      }
    } catch (error) {
      const err = error instanceof Error ? error : new Error(String(error));
      writeJsonLine({
        id: "unknown",
        ok: false,
        output: "",
        truncated: false,
        aborted: false,
        timed_out: false,
        duration_ms: 0,
        steps: [],
        error: { name: err.name, message: scrubSensitiveText(err.message) },
      } satisfies ExecutionResponse);
    }
  };

  input.setEncoding("utf8");
  input.on("data", (chunk: string) => {
    buffer += chunk;
    let newlineIndex = buffer.indexOf("\n");
    while (newlineIndex !== -1) {
      const line = buffer.slice(0, newlineIndex);
      buffer = buffer.slice(newlineIndex + 1);
      processLine(line);
      newlineIndex = buffer.indexOf("\n");
    }
  });

  input.on("end", () => {
    if (buffer.trim().length > 0) {
      processLine(buffer);
      buffer = "";
    }
    inputEnded = true;
    maybeFinish();
  });

  input.on("close", () => {
    inputEnded = true;
    maybeFinish();
  });

  await donePromise;
}
