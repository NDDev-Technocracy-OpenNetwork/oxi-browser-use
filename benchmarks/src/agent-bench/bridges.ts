// SPDX-License-Identifier: Apache-2.0

import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, extname, join } from "node:path";
import { pathToFileURL } from "node:url";
import {
  assertSandboxedChromiumLaunch,
  chromium,
  connectSessionOverUnixSocket,
  ExecutorEngine,
  MAX_UNIX_SOCKET_PATH_BYTES,
  readPngDimensions,
} from "../../../packages/executor/src/index.ts";
import {
  IntegratedStack,
  objects,
  waitFor,
} from "../../../packages/executor/src/testing/integrated-stack.ts";
import type {
  AgentBenchBridgeArm,
  BridgeAction,
  BridgeCleanupReport,
  BridgeRequest,
  BridgeResponse,
  BridgeTelemetryEvent,
  SandboxStatus,
  SavedImageArtifact,
} from "./types.ts";

const REPO_ROOT = join(import.meta.dir, "../../..");
const DEFAULT_PLAYWRITER_RELAY_PORT = 19988;
export const DEFAULT_BRIDGE_TIMEOUT_MS = 60_000;
const POST_DISCONNECT_SETTLE_MS = 5_000;
const PLAYWRITER_POST_DISPOSE_OBSERVE_MS = 1_500;
const MAX_STDERR_TAIL_CHARS = 8_192;

export function appendBoundedTail(
  current: string,
  chunk: string,
  maxChars = MAX_STDERR_TAIL_CHARS,
): string {
  const combined = current + chunk;
  return combined.length > maxChars ? combined.slice(combined.length - maxChars) : combined;
}

export function parseProcCmdline(raw: string): string[] {
  return raw.split("\0").filter((arg) => arg.length > 0);
}

export function isChromeCmdline(argv: readonly string[]): boolean {
  const exe = argv[0] ?? "";
  if (exe.length === 0) {
    return false;
  }
  const base = exe.slice(exe.lastIndexOf("/") + 1).toLowerCase();
  return (
    base === "chrome" ||
    base === "chromium" ||
    base === "chromium-browser" ||
    base === "google-chrome" ||
    base === "google-chrome-beta"
  );
}

export function isSandboxDisabledInCmdline(argv: readonly string[]): boolean {
  return argv.some((arg) => {
    const lower = arg.trim().toLowerCase();
    return (
      lower === "--no-sandbox" ||
      lower.startsWith("--no-sandbox=") ||
      lower === "--disable-setuid-sandbox" ||
      lower === "--disable-namespace-sandbox"
    );
  });
}

function readLinuxProcCmdline(pid: number): string[] | null {
  if (!existsSync("/proc") || !Number.isInteger(pid) || pid <= 0) {
    return null;
  }
  try {
    const raw = readFileSync(`/proc/${pid}/cmdline`, "utf8");
    const parsed = parseProcCmdline(raw);
    return parsed.length > 0 ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Inspect `/proc/<pid>/cmdline` across the provided root PIDs and their descendants to verify
 * that at least one launched Chrome/Chromium process is observed and lacks `--no-sandbox`.
 */
export function verifyChromeSandboxFromProc(rootPids: readonly number[]): {
  readonly status: SandboxStatus;
  readonly checkedChromePids: number;
  readonly noSandboxDetected: boolean;
} {
  if (!existsSync("/proc")) {
    return { status: "configured", checkedChromePids: 0, noSandboxDetected: false };
  }
  const allPids = new Set<number>();
  for (const root of rootPids) {
    if (root > 0 && isPidAlive(root)) {
      allPids.add(root);
      for (const child of listDescendantPids(root)) {
        allPids.add(child);
      }
    }
  }
  let checkedChromePids = 0;
  let noSandboxDetected = false;
  for (const pid of allPids) {
    const argv = readLinuxProcCmdline(pid);
    if (argv === null || !isChromeCmdline(argv)) {
      continue;
    }
    checkedChromePids += 1;
    if (isSandboxDisabledInCmdline(argv)) {
      noSandboxDetected = true;
    }
  }
  const status: SandboxStatus =
    checkedChromePids > 0 && !noSandboxDetected ? "verified" : "configured";
  return { status, checkedChromePids, noSandboxDetected };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function round(value: number, decimals = 2): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function approxTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

function readPackageVersionSafe(pkgJsonPath: string): string | undefined {
  if (!existsSync(pkgJsonPath)) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
    if (isRecord(parsed) && typeof parsed.version === "string" && parsed.version.length > 0) {
      return parsed.version;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function resolveSandboxedChromeExecutable(): string {
  const candidates = [
    "/opt/google/chrome-beta/chrome",
    "/opt/google/chrome/chrome",
    Bun.which("google-chrome-beta") ?? "",
    Bun.which("google-chrome") ?? "",
    Bun.which("chromium") ?? "",
    Bun.which("chromium-browser") ?? "",
  ].filter((p) => p.length > 0);

  for (const path of candidates) {
    if (existsSync(path)) {
      return path;
    }
  }
  throw new Error(
    "no sandbox-capable Chrome Beta / Chrome / Chromium executable found on this host",
  );
}

function readImageDimensions(
  bytes: Uint8Array,
  mimeType: string,
): { readonly width: number; readonly height: number } {
  if (
    bytes.length >= 24 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    try {
      return readPngDimensions(bytes);
    } catch {
      return { width: 0, height: 0 };
    }
  }
  // Minimal SOF0/SOF2 JPEG header dimension parser.
  if (
    (mimeType.includes("jpeg") || mimeType.includes("jpg")) &&
    bytes.length >= 4 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8
  ) {
    let offset = 2;
    while (offset + 9 < bytes.length) {
      if (bytes[offset] !== 0xff) {
        offset += 1;
        continue;
      }
      const marker = bytes[offset + 1] ?? 0;
      const segLen = ((bytes[offset + 2] ?? 0) << 8) | (bytes[offset + 3] ?? 0);
      if (marker === 0xc0 || marker === 0xc2) {
        const height = ((bytes[offset + 5] ?? 0) << 8) | (bytes[offset + 6] ?? 0);
        const width = ((bytes[offset + 7] ?? 0) << 8) | (bytes[offset + 8] ?? 0);
        return { width, height };
      }
      if (segLen < 2) {
        break;
      }
      offset += 2 + segLen;
    }
  }
  return { width: 0, height: 0 };
}

function snapshotArtifactImages(dir: string): Map<string, number> {
  const result = new Map<string, number>();
  if (!existsSync(dir)) {
    return result;
  }
  const walk = (current: string): void => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const full = join(current, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const ext = extname(entry.name).toLowerCase();
        if (ext === ".png" || ext === ".jpg" || ext === ".jpeg") {
          try {
            const st = statSync(full);
            result.set(full, st.mtimeMs * 1_000_000 + st.size);
          } catch {
            // Ignore transient file races.
          }
        }
      }
    }
  };
  walk(dir);
  return result;
}

function collectNewArtifactImages(
  dir: string,
  before: ReadonlyMap<string, number>,
): SavedImageArtifact[] {
  const after = snapshotArtifactImages(dir);
  const found: SavedImageArtifact[] = [];
  for (const [filePath, stamp] of after.entries()) {
    if (before.get(filePath) === stamp) {
      continue;
    }
    try {
      const bytes = readFileSync(filePath);
      const ext = extname(filePath).toLowerCase();
      const mimeType = ext === ".png" ? "image/png" : "image/jpeg";
      const dims = readImageDimensions(bytes, mimeType);
      found.push({
        path: filePath,
        width: dims.width,
        height: dims.height,
        bytes: bytes.length,
        mimeType,
      });
    } catch {
      // Ignore unreadable transient artifact.
    }
  }
  return found;
}

function saveBase64ImageArtifact(
  artifactsDir: string,
  filename: string,
  base64: string,
  mimeType: string,
): SavedImageArtifact {
  mkdirSync(artifactsDir, { recursive: true });
  const bytes = Buffer.from(base64, "base64");
  const fullPath = join(artifactsDir, filename);
  writeFileSync(fullPath, bytes, { mode: 0o600 });
  const dims = readImageDimensions(bytes, mimeType);
  return {
    path: fullPath,
    width: dims.width,
    height: dims.height,
    bytes: bytes.length,
    mimeType,
  };
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function forceKillTree(pids: readonly number[]): Promise<void> {
  for (const pid of pids) {
    if (isPidAlive(pid)) {
      try {
        process.kill(pid, "SIGTERM");
      } catch {
        // Process already exited.
      }
    }
  }
  await Bun.sleep(250);
  for (const pid of pids) {
    if (isPidAlive(pid)) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Process already exited.
      }
    }
  }
}

function listDescendantPids(rootPid: number): number[] {
  if (!existsSync("/proc")) {
    return [];
  }
  const childrenByParent = new Map<number, number[]>();
  try {
    for (const name of readdirSync("/proc")) {
      if (!/^\d+$/.test(name)) {
        continue;
      }
      const pid = Number.parseInt(name, 10);
      try {
        const statText = readFileSync(`/proc/${name}/stat`, "utf8");
        const closeParen = statText.lastIndexOf(")");
        if (closeParen === -1) {
          continue;
        }
        const fields = statText
          .slice(closeParen + 2)
          .trim()
          .split(/\s+/);
        const ppid = Number.parseInt(fields[1] ?? "", 10);
        if (Number.isInteger(ppid)) {
          const list = childrenByParent.get(ppid) ?? [];
          list.push(pid);
          childrenByParent.set(ppid, list);
        }
      } catch {
        // Process exited while scanning.
      }
    }
  } catch {
    return [];
  }

  const descendants: number[] = [];
  const queue: number[] = [...(childrenByParent.get(rootPid) ?? [])];
  const seen = new Set<number>(queue);
  while (queue.length > 0) {
    const current = queue.shift();
    if (current === undefined) {
      break;
    }
    descendants.push(current);
    for (const child of childrenByParent.get(current) ?? []) {
      if (!seen.has(child)) {
        seen.add(child);
        queue.push(child);
      }
    }
  }
  return descendants;
}

function readLinuxPidRssKiB(pid: number): number {
  try {
    const status = readFileSync(`/proc/${pid}/status`, "utf8");
    const match = /^VmRSS:\s+(\d+)\s+kB$/m.exec(status);
    return match?.[1] !== undefined ? Number.parseInt(match[1], 10) : 0;
  } catch {
    return 0;
  }
}

function measureTreeRssMiB(rootPids: readonly number[]): number {
  const selfMiB = process.memoryUsage().rss / (1024 * 1024);
  if (!existsSync("/proc")) {
    return round(selfMiB, 2);
  }
  const allPids = new Set<number>([process.pid, ...listDescendantPids(process.pid)]);
  for (const root of rootPids) {
    if (root > 0 && isPidAlive(root)) {
      allPids.add(root);
      for (const child of listDescendantPids(root)) {
        allPids.add(child);
      }
    }
  }
  let totalKiB = 0;
  for (const pid of allPids) {
    totalKiB += readLinuxPidRssKiB(pid);
  }
  const treeMiB = totalKiB / 1024;
  return round(Math.max(selfMiB, treeMiB), 2);
}

/**
 * Abstract handler interface implemented by each concrete arm bridge (and mockable in unit tests).
 */
export interface BridgeArmBackend {
  readonly arm: AgentBenchBridgeArm;
  readonly version?: string;
  getTrackedRootPids(): readonly number[];
  handleRequest(
    request: BridgeRequest,
    seq: number,
  ): Promise<{
    readonly ok: boolean;
    readonly output?: string;
    readonly data?: unknown;
    readonly error?: string;
    readonly savedImages?: readonly SavedImageArtifact[];
  }>;
  shutdown(peakRssMiB: number): Promise<BridgeCleanupReport>;
  dispose(): Promise<void>;
}

const OXI_TOOL_SUMMARY = [
  "Oxi Browser Use JS/Playwright Executor (`action: execute`, pass `code` body).",
  "Pre-bound globals:",
  "- `page`: active Playwright Page; `context`: BrowserContext; `state`: persistent object across calls.",
  "- `snapshot({ diff?, search?, selector? })`: shadow+OOPIF-piercing accessibility snapshot returning `{ fullText, text, refs, approxTokens }`.",
  "- `refToLocator(ref, refMap?)`: resolve snapshot ref (e.g. `e12`) to a Playwright Locator.",
  "- `getPageMarkdown(opts?)`: pure-DOM Shadow-piercing semantic Markdown extractor.",
  "- `getCleanHTML(opts?)`: sanitized structural HTML.",
  "- `captureCleanScreenshot({ outputPath })` / `screenshotWithAccessibilityLabels({ outputPath })`: DPR-accurate, strict-CSP-safe PNG capture into artifacts dir.",
  "- `inspect(target)`, `waitForPageLoad(opts?)`, `getLatestLogs(opts?)`, `getStylesForLocator(target)`, `getCDPSession()`, `resolveArtifactPath(relPath)`.",
].join("\n");

const PLAYWRITER_TOOL_SUMMARY = [
  "Playwriter JS/Playwright Executor (`action: execute`, pass `code` body).",
  "Pre-bound globals:",
  "- `context`: BrowserContext; `state`: persistent object across calls (get a page via `context.pages()[0] || await context.newPage()` and store in `state.page`).",
  "- `snapshot({ page, showDiffSinceLastCall? })`: accessibility snapshot returning text.",
  "- `refToLocator({ ref, page })`: resolve snapshot ref string to Playwright locator selector.",
  "- `getPageMarkdown({ page, showDiffSinceLastCall? })`, `getCleanHTML({ page })`.",
  "- `screenshotWithAccessibilityLabels({ page })`: captures labeled PNG screenshot (automatically saved to artifacts dir).",
  "- `getLatestLogs({ page? })`, `waitForPageLoad({ page, timeout? })`, `getCDPSession({ page })`.",
].join("\n");

async function createOxiBackend(artifactsDir: string): Promise<BridgeArmBackend> {
  if (process.env.OXI_E2E_BIN === undefined || process.env.OXI_E2E_BIN.trim().length === 0) {
    const candidates = [
      join(REPO_ROOT, "target/release/oxi-browser-use"),
      join(REPO_ROOT, "target/debug/oxi-browser-use"),
      "/usr/local/bin/oxi-browser-use",
    ];
    for (const binPath of candidates) {
      if (existsSync(binPath)) {
        process.env.OXI_E2E_BIN = binPath;
        break;
      }
    }
  }

  const stack = new IntegratedStack();
  await stack.startDaemon();
  const profile = await stack.addProfile("agent-bench");
  const baselineTabIds = new Set((await profile.tabs()).map((t) => t.id));
  const opened = await stack.open(profile, "agent-bench");
  const session = await connectSessionOverUnixSocket({
    socketPath: opened.socketPath,
    sessionToken: opened.token,
    artifactsDir,
  });
  const engine = new ExecutorEngine({ session, artifactsDir });
  const version = readPackageVersionSafe(join(REPO_ROOT, "packages/executor/package.json"));
  const daemonPid = await stack.daemonPid().catch(() => 0);

  let disposed = false;

  return {
    arm: "oxi",
    ...(version !== undefined ? { version } : {}),
    getTrackedRootPids(): readonly number[] {
      return daemonPid > 0 ? [daemonPid] : [];
    },
    async handleRequest(request, seq) {
      if (request.action === "tools" || request.action === "list_tools") {
        return {
          ok: true,
          output: OXI_TOOL_SUMMARY,
          data: {
            interface: "code",
            helpers: [
              "page",
              "context",
              "state",
              "snapshot",
              "refToLocator",
              "getPageMarkdown",
              "getCleanHTML",
              "captureCleanScreenshot",
              "screenshotWithAccessibilityLabels",
              "inspect",
              "waitForPageLoad",
              "getLatestLogs",
              "getStylesForLocator",
              "getCDPSession",
            ],
          },
        };
      }
      if (request.action !== "execute" || request.code === undefined) {
        return { ok: false, error: `unsupported action "${request.action}" for oxi arm` };
      }

      const beforeImages = snapshotArtifactImages(artifactsDir);
      const res = await engine.execute({
        id: `oxi-${seq}`,
        code: request.code,
        timeout_ms: request.timeout_ms ?? DEFAULT_BRIDGE_TIMEOUT_MS,
      });
      const savedImages = collectNewArtifactImages(artifactsDir, beforeImages);
      return {
        ok: res.ok,
        output: res.output,
        ...(res.error !== undefined ? { error: `${res.error.name}: ${res.error.message}` } : {}),
        ...(savedImages.length > 0 ? { savedImages } : {}),
      };
    },
    async shutdown(peakRssMiB): Promise<BridgeCleanupReport> {
      const ownedBefore = await stack.ownedTabs(opened);
      const tabsBeforeExit = ownedBefore.length;
      const started = performance.now();

      // Simulate CLI/agent exit WITHOUT calling manual session close: emit abnormal WS close 4000.
      await session.close({ abnormal: true, reason: "agent_exit" });

      const deadline = performance.now() + POST_DISCONNECT_SETTLE_MS;
      let survivingTabs = tabsBeforeExit;
      let survivingSessions = 1;

      while (performance.now() < deadline) {
        const liveTabs = await profile.tabs();
        const ownedSet = new Set(ownedBefore);
        survivingTabs = liveTabs.filter(
          (tab) => ownedSet.has(tab.id) || !baselineTabIds.has(tab.id),
        ).length;
        const listed = await stack.cli("session", "list");
        survivingSessions = objects(listed.sessions).length;
        if (survivingTabs === 0 && survivingSessions === 0) {
          break;
        }
        await Bun.sleep(25);
      }

      const cleanupMs = round(performance.now() - started, 2);
      return {
        arm: "oxi",
        ...(version !== undefined ? { armVersion: version } : {}),
        measuredAt: new Date().toISOString(),
        sandboxStatus: "verified",
        tabsBeforeExit,
        survivingTabsAfterDisconnect: survivingTabs,
        survivingSessionsAfterDisconnect: survivingSessions,
        survivingProcessesAfterDisconnect: null,
        cleanupMs,
        peakRssMiB,
        notes:
          "Persistent-browser extension mode (browser intentionally remains alive while agent tab and daemon session teardown are measured; chrome://sandbox verified by IntegratedStack). Abnormal WebSocket close code 4000 emitted without manual session close over a 5000ms settlement window.",
      };
    },
    async dispose(): Promise<void> {
      if (disposed) {
        return;
      }
      disposed = true;
      await session.close({ abnormal: true, reason: "bridge_dispose" }).catch(() => {});
      await stack.dispose();
    },
  };
}

interface PlaywriterExecuteResult {
  readonly text: string;
  readonly images: readonly { readonly data: string; readonly mimeType: string }[];
  readonly screenshots: readonly {
    readonly path: string;
    readonly base64: string;
    readonly mimeType: string;
    readonly snapshot: string;
    readonly labelCount: number;
  }[];
  readonly isError: boolean;
}

interface PlaywriterExecutorInstance {
  execute(
    code: string,
    options?: { readonly timeout?: number; readonly signal?: AbortSignal },
  ): Promise<PlaywriterExecuteResult>;
  dispose(): Promise<void>;
}

type PlaywriterExecutorCtor = new (options: {
  readonly cdpConfig: {
    readonly host?: string;
    readonly port?: number;
    readonly directCdpUrl?: string;
  };
  readonly cwd: string;
  readonly logger?: {
    readonly log: (...args: readonly unknown[]) => void;
    readonly error: (...args: readonly unknown[]) => void;
  };
}) => PlaywriterExecutorInstance;

interface PlaywriterRelayServer {
  disconnectExtensions(): void;
  close(): void;
}

type StartPlaywriterRelayFn = (options?: {
  readonly port?: number;
  readonly host?: string;
  readonly logger?: {
    readonly log: (...args: readonly unknown[]) => void;
    readonly error: (...args: readonly unknown[]) => void;
  };
  readonly cdpLogger?: {
    readonly log: (entry: unknown) => void;
    readonly flush: () => Promise<void>;
    readonly logFilePath: string;
  };
  readonly sessionCounterFile?: string;
}) => Promise<PlaywriterRelayServer>;

async function loadPlaywriterModules(peerDir: string): Promise<{
  readonly ExecutorCtor: PlaywriterExecutorCtor;
  readonly startRelay: StartPlaywriterRelayFn;
  readonly extensionIds?: string[];
  readonly version?: string;
}> {
  const pkgRoot = join(peerDir, "node_modules", "playwriter");
  const executorPath = join(pkgRoot, "dist", "executor.js");
  const relayPath = join(pkgRoot, "dist", "cdp-relay.js");
  const utilsPath = join(pkgRoot, "dist", "utils.js");
  if (!existsSync(executorPath) || !existsSync(relayPath)) {
    throw new Error(`playwriter package not found under PEER_BENCH_DIR (${pkgRoot})`);
  }
  process.env.PLAYWRITER_TELEMETRY = "0";
  process.env.DO_NOT_TRACK = "1";

  const execMod: unknown = await import(pathToFileURL(executorPath).href);
  const relayMod: unknown = await import(pathToFileURL(relayPath).href);
  let extensionIds: string[] | undefined;
  if (existsSync(utilsPath)) {
    const utilsMod: unknown = await import(pathToFileURL(utilsPath).href);
    if (isRecord(utilsMod) && Array.isArray(utilsMod.EXTENSION_IDS)) {
      extensionIds = utilsMod.EXTENSION_IDS as string[];
    }
  }
  if (!isRecord(execMod) || typeof execMod.PlaywrightExecutor !== "function") {
    throw new Error(`playwriter module at ${executorPath} missing PlaywrightExecutor export`);
  }
  if (!isRecord(relayMod) || typeof relayMod.startPlayWriterCDPRelayServer !== "function") {
    throw new Error(
      `playwriter module at ${relayPath} missing startPlayWriterCDPRelayServer export`,
    );
  }
  const version = readPackageVersionSafe(join(pkgRoot, "package.json"));
  return {
    ExecutorCtor: execMod.PlaywrightExecutor as PlaywriterExecutorCtor,
    startRelay: relayMod.startPlayWriterCDPRelayServer as StartPlaywriterRelayFn,
    ...(extensionIds !== undefined ? { extensionIds } : {}),
    ...(version !== undefined ? { version } : {}),
  };
}

function collectPlaywriterResultImages(
  arm: AgentBenchBridgeArm,
  artifactsDir: string,
  seq: number,
  beforeImages: ReadonlyMap<string, number>,
  res: PlaywriterExecuteResult,
): SavedImageArtifact[] {
  const images = collectNewArtifactImages(artifactsDir, beforeImages);
  let idx = 0;
  for (const shot of res.screenshots) {
    if (shot.base64.length > 0) {
      idx += 1;
      const mime = shot.mimeType || "image/png";
      const ext = mime.includes("jpeg") ? "jpg" : "png";
      images.push(
        saveBase64ImageArtifact(
          artifactsDir,
          `${arm}-shot-${seq}-${idx}.${ext}`,
          shot.base64,
          mime,
        ),
      );
    }
  }
  for (const img of res.images) {
    if (img.data.length > 0) {
      idx += 1;
      const mime = img.mimeType || "image/png";
      const ext = mime.includes("jpeg") ? "jpg" : "png";
      images.push(
        saveBase64ImageArtifact(artifactsDir, `${arm}-img-${seq}-${idx}.${ext}`, img.data, mime),
      );
    }
  }
  return images;
}

/**
 * Primary Playwriter arm driving the actual shipped MV3 extension (`playwriter-ext`) over
 * Playwriter's local CDP relay server inside an isolated sandboxed Chrome persistent context.
 */
async function createPlaywriterExtBackend(
  artifactsDir: string,
  peerDir: string,
  playwriterExtDir: string,
  relayPort: number,
): Promise<BridgeArmBackend> {
  if (
    playwriterExtDir.trim().length === 0 ||
    !existsSync(join(playwriterExtDir, "manifest.json"))
  ) {
    throw new Error(
      `playwriter-ext requires --playwriter-ext-dir / PLAYWRITER_EXT_DIR containing an unpacked manifest.json (got "${playwriterExtDir}")`,
    );
  }
  const { ExecutorCtor, startRelay, extensionIds, version } = await loadPlaywriterModules(peerDir);
  const chromeExe = resolveSandboxedChromeExecutable();

  const tempRoot = realpathSync(mkdtempSync(join(tmpdir(), "oxi-pw-ext-")));
  const userDataDir = join(tempRoot, "profile");
  const sessionCounterFile = join(tempRoot, "session-counter");
  const silentLogger = { log: () => {}, error: () => {} };

  const relay = await startRelay({
    port: relayPort,
    host: "127.0.0.1",
    logger: silentLogger,
    cdpLogger: {
      log: () => {},
      flush: async () => {},
      logFilePath: join(tempRoot, "cdp.jsonl"),
    },
    sessionCounterFile,
  });

  const chromeArgs = [
    "--enable-unsafe-extension-debugging",
    // Hermetic loopback DNS parity with the oxi bridge so policy checks fail fast offline.
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
  ];
  assertSandboxedChromiumLaunch({ chromiumSandbox: true, args: chromeArgs });

  const env: Record<string, string> = {
    HOME: tempRoot,
    PATH: "/usr/bin:/bin",
    LANG: "C.UTF-8",
    TMPDIR: tempRoot,
    DBUS_SESSION_BUS_ADDRESS: "disabled:",
    PLAYWRITER_TELEMETRY: "0",
    DO_NOT_TRACK: "1",
  };
  for (const key of ["DISPLAY", "XAUTHORITY"] as const) {
    const val = process.env[key];
    if (val !== undefined) {
      env[key] = val;
    }
  }

  let context: Awaited<ReturnType<typeof chromium.launchPersistentContext>> | null = null;
  let executor: PlaywriterExecutorInstance | null = null;
  let disposed = false;

  const cleanupAll = async (): Promise<void> => {
    if (disposed) {
      return;
    }
    disposed = true;
    try {
      await executor?.dispose();
    } catch {
      // Best-effort executor teardown.
    }
    try {
      await context?.close();
    } catch {
      // Best-effort Chrome teardown.
    }
    try {
      relay.disconnectExtensions();
      relay.close();
    } catch {
      // Best-effort relay teardown.
    }
    rmSync(tempRoot, { recursive: true, force: true });
  };

  try {
    context = await chromium.launchPersistentContext(userDataDir, {
      executablePath: chromeExe,
      chromiumSandbox: true,
      headless: process.env.DISPLAY === undefined,
      ignoreDefaultArgs: ["--disable-extensions"],
      args: chromeArgs,
      env,
      viewport: null,
      timeout: 180_000,
    });

    const browser = context.browser();
    if (browser === null) {
      throw new Error("persistent Chrome context exposes no browser handle");
    }

    // Enable Developer Mode and load the official unpacked Playwriter MV3 extension.
    const devPage = await context.newPage();
    try {
      await devPage.goto("chrome://extensions");
      await devPage.evaluate(
        "chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true })",
      );
    } finally {
      await devPage.close();
    }

    const browserCdp = await browser.newBrowserCDPSession();
    const sendCdp = browserCdp.send.bind(browserCdp) as (
      method: string,
      params: object,
    ) => Promise<unknown>;
    const loaded = await sendCdp("Extensions.loadUnpacked", {
      path: realpathSync(playwriterExtDir),
    });
    if (
      isRecord(loaded) &&
      typeof loaded.id === "string" &&
      loaded.id.length > 0 &&
      extensionIds !== undefined &&
      !extensionIds.includes(loaded.id)
    ) {
      // Production Playwriter zip ships without a manifest "key", so unpacked loading derives a
      // path-based extension ID. Register it in the in-process relay allowlist without mutating
      // the shipped upstream extension or package files.
      extensionIds.push(loaded.id);
    }

    // Locate Playwriter's extension service worker exposing `toggleExtensionForActiveTab`.
    const sw = await waitFor(
      "playwriter extension service worker",
      async () => {
        for (const worker of context?.serviceWorkers() ?? []) {
          if (!worker.url().startsWith("chrome-extension://")) {
            continue;
          }
          const hasToggle = await worker
            .evaluate("typeof globalThis.toggleExtensionForActiveTab === 'function'")
            .catch(() => false);
          if (hasToggle === true) {
            return worker;
          }
        }
        return undefined;
      },
      30_000,
    );

    const activePage = context.pages()[0] ?? (await context.newPage());
    await activePage.goto(`http://127.0.0.1:${relayPort}/version`);
    await activePage.bringToFront();

    // Activate Playwriter extension on the active tab and wait for relay connection.
    await sw.evaluate("globalThis.toggleExtensionForActiveTab()");

    const isRelayConnected = async (): Promise<boolean> => {
      try {
        const res = await fetch(`http://127.0.0.1:${relayPort}/extension/status`);
        if (res.ok) {
          const parsed: unknown = await res.json();
          if (isRecord(parsed) && parsed.connected === true) {
            return true;
          }
        }
      } catch {
        // Retry until ready.
      }
      try {
        const res = await fetch(`http://127.0.0.1:${relayPort}/extensions/status`);
        if (res.ok) {
          const parsed: unknown = await res.json();
          if (
            isRecord(parsed) &&
            Array.isArray(parsed.extensions) &&
            parsed.extensions.length > 0
          ) {
            return true;
          }
        }
      } catch {
        // Retry until ready.
      }
      return false;
    };

    try {
      await waitFor(
        "playwriter extension relay connection",
        async () => ((await isRelayConnected()) ? true : undefined),
        15_000,
      );
    } catch {
      // Retry toggle once in case the service worker initialized right after first call.
      await activePage.bringToFront();
      await sw.evaluate("globalThis.toggleExtensionForActiveTab()");
      await waitFor(
        "playwriter extension relay connection (retry)",
        async () => ((await isRelayConnected()) ? true : undefined),
        15_000,
      );
    }

    executor = new ExecutorCtor({
      cdpConfig: { host: "127.0.0.1", port: relayPort },
      cwd: artifactsDir,
      logger: silentLogger,
    });
  } catch (error) {
    await cleanupAll();
    throw error;
  }

  const activeContext = context;
  const activeExecutor = executor;
  let sandboxVerified = false;
  let sandboxDisabledObserved = false;

  const sampleSandboxStatus = (): SandboxStatus => {
    const check = verifyChromeSandboxFromProc([process.pid]);
    if (check.noSandboxDetected) {
      sandboxDisabledObserved = true;
    } else if (check.status === "verified") {
      sandboxVerified = true;
    }
    return sandboxVerified && !sandboxDisabledObserved ? "verified" : "configured";
  };
  sampleSandboxStatus();

  const countOpenUserPages = (): number =>
    activeContext
      .pages()
      .filter(
        (p) =>
          !p.isClosed() &&
          !p.url().startsWith("chrome://") &&
          !p.url().startsWith("chrome-extension://"),
      ).length;

  return {
    arm: "playwriter-ext",
    ...(version !== undefined ? { version } : {}),
    getTrackedRootPids(): readonly number[] {
      return [];
    },
    async handleRequest(request, seq) {
      if (request.action === "tools" || request.action === "list_tools") {
        return {
          ok: true,
          output: PLAYWRITER_TOOL_SUMMARY,
          data: {
            interface: "code",
            mode: "extension-relay",
            relayPort,
            helpers: [
              "context",
              "state",
              "snapshot",
              "refToLocator",
              "getPageMarkdown",
              "getCleanHTML",
              "screenshotWithAccessibilityLabels",
              "getLatestLogs",
              "waitForPageLoad",
              "getCDPSession",
            ],
          },
        };
      }
      if (request.action !== "execute" || request.code === undefined) {
        return {
          ok: false,
          error: `unsupported action "${request.action}" for playwriter-ext arm`,
        };
      }

      const beforeImages = snapshotArtifactImages(artifactsDir);
      const res = await activeExecutor.execute(request.code, {
        timeout: request.timeout_ms ?? DEFAULT_BRIDGE_TIMEOUT_MS,
      });
      sampleSandboxStatus();
      const savedImages = collectPlaywriterResultImages(
        "playwriter-ext",
        artifactsDir,
        seq,
        beforeImages,
        res,
      );
      return {
        ok: !res.isError,
        output: res.text,
        ...(res.isError ? { error: res.text.slice(0, 500) } : {}),
        ...(savedImages.length > 0 ? { savedImages } : {}),
      };
    },
    async shutdown(peakRssMiB): Promise<BridgeCleanupReport> {
      const sandboxStatus = sampleSandboxStatus();
      const tabsBeforeExit = countOpenUserPages();
      const started = performance.now();

      // Dispose executor WITHOUT manually closing tabs first, then observe up to 1500ms.
      await activeExecutor.dispose();
      const deadline = performance.now() + PLAYWRITER_POST_DISPOSE_OBSERVE_MS;
      let survivingTabs = countOpenUserPages();
      while (survivingTabs > 0 && performance.now() < deadline) {
        await Bun.sleep(50);
        survivingTabs = countOpenUserPages();
      }

      const cleanupMs = round(performance.now() - started, 2);
      return {
        arm: "playwriter-ext",
        ...(version !== undefined ? { armVersion: version } : {}),
        measuredAt: new Date().toISOString(),
        sandboxStatus,
        tabsBeforeExit,
        survivingTabsAfterDisconnect: survivingTabs,
        survivingSessionsAfterDisconnect: null,
        survivingProcessesAfterDisconnect: null,
        cleanupMs,
        peakRssMiB,
        notes:
          "Persistent-browser extension mode (browser intentionally remains alive while agent tab teardown is measured). Real shipped Playwriter MV3 extension + local CDP relay; disposed PlaywrightExecutor without manual tab close and observed surviving pages in BrowserContext for up to 1500ms.",
      };
    },
    dispose: cleanupAll,
  };
}

async function queryDirectCdpPageTargets(wsUrl: string): Promise<number> {
  // Primary: real CDP `Target.getTargets` over the direct browser WebSocket URL.
  try {
    const count = await new Promise<number>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const timer = setTimeout(() => {
        ws.close();
        reject(new Error("Target.getTargets timed out"));
      }, 5_000);
      ws.addEventListener("open", () => {
        ws.send(JSON.stringify({ id: 1, method: "Target.getTargets" }));
      });
      ws.addEventListener("message", (event) => {
        try {
          const parsed: unknown = JSON.parse(String(event.data));
          if (isRecord(parsed) && parsed.id === 1 && isRecord(parsed.result)) {
            const infos = parsed.result.targetInfos;
            if (Array.isArray(infos)) {
              const pages = infos.filter(
                (info) =>
                  isRecord(info) &&
                  info.type === "page" &&
                  typeof info.url === "string" &&
                  !info.url.startsWith("chrome://") &&
                  !info.url.startsWith("chrome-extension://"),
              );
              clearTimeout(timer);
              ws.close();
              resolve(pages.length);
            }
          }
        } catch {
          // Ignore non-matching messages.
        }
      });
      ws.addEventListener("error", () => {
        clearTimeout(timer);
        reject(new Error("CDP WebSocket error"));
      });
    });
    return count;
  } catch {
    // Fallback: loopback DevTools `/json/list` HTTP endpoint on the same port.
    const parsedUrl = new URL(wsUrl);
    const res = await fetch(`http://127.0.0.1:${parsedUrl.port}/json/list`);
    if (!res.ok) {
      return 0;
    }
    const list: unknown = await res.json();
    if (!Array.isArray(list)) {
      return 0;
    }
    return list.filter((item) => isRecord(item) && item.type === "page").length;
  }
}

/**
 * Direct-CDP Playwriter comparator (`playwriter-direct`), explicitly separated from the
 * shipped MV3 extension comparator (`playwriter-ext`).
 */
async function createPlaywriterDirectBackend(
  artifactsDir: string,
  peerDir: string,
): Promise<BridgeArmBackend> {
  const { ExecutorCtor, version } = await loadPlaywriterModules(peerDir);
  const chromeExe = resolveSandboxedChromeExecutable();

  const tempRoot = realpathSync(mkdtempSync(join(tmpdir(), "oxi-pw-direct-")));
  const profileDir = join(tempRoot, "profile");
  const baseArgs: string[] = [
    ...(process.env.DISPLAY === undefined ? ["--headless=new"] : []),
    "--remote-debugging-port=0",
    "--remote-debugging-address=127.0.0.1",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-sync",
    "--mute-audio",
  ];
  assertSandboxedChromiumLaunch({
    chromiumSandbox: true,
    args: baseArgs,
    allowLoopbackRemoteDebugging: true,
  });

  const proc = Bun.spawn([chromeExe, ...baseArgs, `--user-data-dir=${profileDir}`, "about:blank"], {
    stdout: "ignore",
    stderr: "pipe",
  });

  let stderrTail = "";
  const wsUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
    const timer = setTimeout(() => {
      proc.kill();
      rejectUrl(new Error("timed out waiting for Chrome direct CDP WebSocket URL"));
    }, 20_000);

    (async () => {
      const reader = proc.stderr.getReader();
      const decoder = new TextDecoder();
      let resolved = false;
      let startupBuf = "";
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) {
            break;
          }
          const text = decoder.decode(value, { stream: true });
          stderrTail = appendBoundedTail(stderrTail, text);
          if (!resolved) {
            startupBuf += text;
            const match = /DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/\S+)/.exec(startupBuf);
            if (match?.[1] !== undefined) {
              resolved = true;
              startupBuf = "";
              clearTimeout(timer);
              resolveUrl(match[1]);
              // Continue draining Chrome stderr into the bounded tail buffer until EOF so the pipe never blocks.
            }
          }
        }
        if (!resolved) {
          clearTimeout(timer);
          rejectUrl(
            new Error(`Chrome exited before DevTools listening: ${stderrTail.slice(-400)}`),
          );
        }
      } catch (err) {
        if (!resolved) {
          clearTimeout(timer);
          rejectUrl(err instanceof Error ? err : new Error(String(err)));
        }
      } finally {
        reader.releaseLock();
      }
    })();
  }).catch((error: unknown) => {
    rmSync(tempRoot, { recursive: true, force: true });
    throw error;
  });

  const executor = new ExecutorCtor({
    cdpConfig: { directCdpUrl: wsUrl },
    cwd: artifactsDir,
    logger: { log: () => {}, error: () => {} },
  });

  let sandboxVerified = false;
  let sandboxDisabledObserved = false;
  const sampleSandboxStatus = (): SandboxStatus => {
    const check = verifyChromeSandboxFromProc([proc.pid]);
    if (check.noSandboxDetected) {
      sandboxDisabledObserved = true;
    } else if (check.status === "verified") {
      sandboxVerified = true;
    }
    return sandboxVerified && !sandboxDisabledObserved ? "verified" : "configured";
  };
  sampleSandboxStatus();

  let disposed = false;

  return {
    arm: "playwriter-direct",
    ...(version !== undefined ? { version } : {}),
    getTrackedRootPids(): readonly number[] {
      return [proc.pid];
    },
    async handleRequest(request, seq) {
      if (request.action === "tools" || request.action === "list_tools") {
        return {
          ok: true,
          output: PLAYWRITER_TOOL_SUMMARY,
          data: {
            interface: "code",
            mode: "direct-cdp",
            helpers: [
              "context",
              "state",
              "snapshot",
              "refToLocator",
              "getPageMarkdown",
              "getCleanHTML",
              "screenshotWithAccessibilityLabels",
              "getLatestLogs",
              "waitForPageLoad",
              "getCDPSession",
            ],
          },
        };
      }
      if (request.action !== "execute" || request.code === undefined) {
        return {
          ok: false,
          error: `unsupported action "${request.action}" for playwriter-direct arm`,
        };
      }

      const beforeImages = snapshotArtifactImages(artifactsDir);
      const res = await executor.execute(request.code, {
        timeout: request.timeout_ms ?? DEFAULT_BRIDGE_TIMEOUT_MS,
      });
      sampleSandboxStatus();
      const savedImages = collectPlaywriterResultImages(
        "playwriter-direct",
        artifactsDir,
        seq,
        beforeImages,
        res,
      );
      return {
        ok: !res.isError,
        output: res.text,
        ...(res.isError ? { error: res.text.slice(0, 500) } : {}),
        ...(savedImages.length > 0 ? { savedImages } : {}),
      };
    },
    async shutdown(peakRssMiB): Promise<BridgeCleanupReport> {
      const sandboxStatus = sampleSandboxStatus();
      const tabsBeforeExit = await queryDirectCdpPageTargets(wsUrl);
      const started = performance.now();

      // Dispose executor WITHOUT manually closing tabs, then observe up to 1500ms via CDP Target.getTargets.
      await executor.dispose();
      const deadline = performance.now() + PLAYWRITER_POST_DISPOSE_OBSERVE_MS;
      let survivingTabs = await queryDirectCdpPageTargets(wsUrl);
      while (survivingTabs > 0 && performance.now() < deadline) {
        await Bun.sleep(50);
        survivingTabs = await queryDirectCdpPageTargets(wsUrl);
      }

      const survivingProcs = isPidAlive(proc.pid) ? 1 : 0;
      const cleanupMs = round(performance.now() - started, 2);

      return {
        arm: "playwriter-direct",
        ...(version !== undefined ? { armVersion: version } : {}),
        measuredAt: new Date().toISOString(),
        sandboxStatus,
        tabsBeforeExit,
        survivingTabsAfterDisconnect: survivingTabs,
        survivingSessionsAfterDisconnect: null,
        survivingProcessesAfterDisconnect: survivingProcs,
        cleanupMs,
        peakRssMiB,
        notes:
          "Direct-CDP mode (no extension; dedicated Chrome process). Disposed PlaywrightExecutor without closing tabs and observed surviving targets via CDP Target.getTargets for up to 1500ms.",
      };
    },
    async dispose(): Promise<void> {
      if (disposed) {
        return;
      }
      disposed = true;
      await executor.dispose().catch(() => {});
      try {
        proc.kill();
        await proc.exited;
      } catch {
        // Ignore already-exited browser.
      }
      rmSync(tempRoot, { recursive: true, force: true });
    },
  };
}

/**
 * Minimal stdio JSON-RPC 2.0 client for unmodified external MCP servers.
 */
class StdioMcpClient {
  readonly proc: Bun.Subprocess<"pipe", "pipe", "pipe">;
  private nextId = 1;
  private readonly pending = new Map<
    number,
    {
      readonly resolve: (val: unknown) => void;
      readonly reject: (err: Error) => void;
      readonly timer: ReturnType<typeof setTimeout>;
    }
  >();
  private closed = false;
  private stderrTail = "";

  constructor(cmd: readonly string[], env: Readonly<Record<string, string>>, cwd: string) {
    this.proc = Bun.spawn([...cmd], {
      cwd,
      env: { ...env },
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    void this.readLoop();
    void this.drainStderr();
  }

  private async drainStderr(): Promise<void> {
    const reader = this.proc.stderr.getReader();
    const decoder = new TextDecoder();
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          break;
        }
        const text = decoder.decode(value, { stream: true });
        this.stderrTail = appendBoundedTail(this.stderrTail, text);
      }
    } catch {
      // Ignore stream termination errors during teardown.
    } finally {
      reader.releaseLock();
    }
  }

  getStderrTail(): string {
    return this.stderrTail;
  }

  private async readLoop(): Promise<void> {
    const reader = this.proc.stdout.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          break;
        }
        buf += decoder.decode(value, { stream: true });
        for (;;) {
          const nl = buf.indexOf("\n");
          if (nl === -1) {
            break;
          }
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (line.length === 0) {
            continue;
          }
          try {
            const msg: unknown = JSON.parse(line);
            if (isRecord(msg) && typeof msg.id === "number") {
              const entry = this.pending.get(msg.id);
              if (entry !== undefined) {
                this.pending.delete(msg.id);
                clearTimeout(entry.timer);
                if (isRecord(msg.error)) {
                  const errMsg =
                    typeof msg.error.message === "string"
                      ? msg.error.message
                      : JSON.stringify(msg.error);
                  entry.reject(new Error(`MCP error: ${errMsg}`));
                } else {
                  entry.resolve(msg.result);
                }
              }
            }
          } catch {
            // Ignore non-JSON log lines if any.
          }
        }
      }
    } finally {
      reader.releaseLock();
      this.closed = true;
      const tail = this.stderrTail.trim().slice(-300);
      const closeMsg =
        tail.length > 0
          ? `MCP server stdout closed while awaiting response (stderr: ${tail})`
          : "MCP server stdout closed while awaiting response";
      for (const [id, entry] of this.pending.entries()) {
        this.pending.delete(id);
        clearTimeout(entry.timer);
        entry.reject(new Error(closeMsg));
      }
    }
  }

  async request(
    method: string,
    params: Record<string, unknown>,
    timeoutMs = DEFAULT_BRIDGE_TIMEOUT_MS,
  ): Promise<unknown> {
    if (this.closed) {
      throw new Error("MCP client is closed");
    }
    const id = this.nextId;
    this.nextId += 1;
    const payload = `${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`;
    return await new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP request "${method}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(payload);
      this.proc.stdin.flush();
    });
  }

  notify(method: string, params: Record<string, unknown> = {}): void {
    if (this.closed) {
      return;
    }
    const payload = `${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`;
    this.proc.stdin.write(payload);
    this.proc.stdin.flush();
  }

  async initialize(): Promise<void> {
    await this.request("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "oxi-agent-bench", version: "0.1.4" },
    });
    this.notify("notifications/initialized", {});
  }

  closeStdin(): void {
    try {
      this.proc.stdin.end();
    } catch {
      // Ignore already-closed stdin.
    }
  }
}

async function createStdioMcpBackend(
  arm: "playwright-mcp" | "chrome-devtools-mcp",
  artifactsDir: string,
  peerDir: string,
): Promise<BridgeArmBackend> {
  const binName = arm === "playwright-mcp" ? "playwright-mcp" : "chrome-devtools-mcp";
  const binPath = join(peerDir, "node_modules", ".bin", binName);
  if (!existsSync(binPath)) {
    throw new Error(`${binName} binary not found under PEER_BENCH_DIR (${binPath})`);
  }

  const pkgJsonPath =
    arm === "playwright-mcp"
      ? join(peerDir, "node_modules", "@playwright", "mcp", "package.json")
      : join(peerDir, "node_modules", "chrome-devtools-mcp", "package.json");
  const version = readPackageVersionSafe(pkgJsonPath);

  const isHeadless = process.env.DISPLAY === undefined;
  const cmd: string[] = [binPath];
  if (arm === "playwright-mcp") {
    const chromeExe = resolveSandboxedChromeExecutable();
    cmd.push("--executable-path", chromeExe, "--isolated", "--caps=vision,devtools");
    if (isHeadless) {
      cmd.push("--headless");
    }
  } else {
    cmd.push("--channel=beta", "--isolated", "--usageStatistics=false", "--performanceCrux=false");
    if (isHeadless) {
      cmd.push("--headless");
    }
  }

  const tempHome = realpathSync(mkdtempSync(join(tmpdir(), `oxi-${arm}-`)));
  const env: Record<string, string> = {
    HOME: tempHome,
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    LANG: "C.UTF-8",
    TMPDIR: tempHome,
    DO_NOT_TRACK: "1",
    ...(arm === "chrome-devtools-mcp" ? { CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS: "1" } : {}),
  };
  for (const key of ["DISPLAY", "XAUTHORITY"] as const) {
    const val = process.env[key];
    if (val !== undefined) {
      env[key] = val;
    }
  }

  const client = new StdioMcpClient(cmd, env, artifactsDir);
  try {
    await client.initialize();
  } catch (error) {
    client.proc.kill();
    rmSync(tempHome, { recursive: true, force: true });
    throw error;
  }

  let sandboxVerified = false;
  let sandboxDisabledObserved = false;
  const sampleSandboxStatus = (): SandboxStatus => {
    const check = verifyChromeSandboxFromProc([client.proc.pid]);
    if (check.noSandboxDetected) {
      sandboxDisabledObserved = true;
    } else if (check.status === "verified") {
      sandboxVerified = true;
    }
    return sandboxVerified && !sandboxDisabledObserved ? "verified" : "configured";
  };
  sampleSandboxStatus();

  let disposed = false;

  return {
    arm,
    ...(version !== undefined ? { version } : {}),
    getTrackedRootPids(): readonly number[] {
      return [client.proc.pid];
    },
    async handleRequest(request, seq) {
      if (request.action === "tools" || request.action === "list_tools") {
        const result = await client.request(
          "tools/list",
          {},
          request.timeout_ms ?? DEFAULT_BRIDGE_TIMEOUT_MS,
        );
        sampleSandboxStatus();
        const text = JSON.stringify(result);
        return { ok: true, output: text, data: result };
      }
      if (request.action !== "call_tool" || request.name === undefined) {
        return { ok: false, error: `unsupported action "${request.action}" for ${arm} arm` };
      }

      const beforeImages = snapshotArtifactImages(artifactsDir);
      const result = await client.request(
        "tools/call",
        { name: request.name, arguments: request.arguments ?? {} },
        request.timeout_ms ?? DEFAULT_BRIDGE_TIMEOUT_MS,
      );
      sampleSandboxStatus();

      const savedImages = collectNewArtifactImages(artifactsDir, beforeImages);
      const textParts: string[] = [];
      let isError = false;
      let imgIdx = 0;

      if (isRecord(result)) {
        isError = result.isError === true;
        if (Array.isArray(result.content)) {
          for (const item of result.content) {
            if (!isRecord(item)) {
              continue;
            }
            if (item.type === "text" && typeof item.text === "string") {
              textParts.push(item.text);
            } else if (item.type === "image" && typeof item.data === "string") {
              imgIdx += 1;
              const mime = typeof item.mimeType === "string" ? item.mimeType : "image/png";
              const ext = mime.includes("jpeg") ? "jpg" : "png";
              const saved = saveBase64ImageArtifact(
                artifactsDir,
                `${arm}-${seq}-${imgIdx}.${ext}`,
                item.data,
                mime,
              );
              savedImages.push(saved);
              textParts.push(
                `[saved image: ${saved.path} (${saved.width}x${saved.height}, ${saved.bytes} bytes)]`,
              );
            } else {
              textParts.push(JSON.stringify(item));
            }
          }
        } else {
          textParts.push(JSON.stringify(result));
        }
      } else {
        textParts.push(String(result));
      }

      const output = textParts.join("\n");
      return {
        ok: !isError,
        output,
        ...(isError ? { error: output.slice(0, 500) } : {}),
        ...(savedImages.length > 0 ? { savedImages } : {}),
      };
    },
    async shutdown(peakRssMiB): Promise<BridgeCleanupReport> {
      const sandboxStatus = sampleSandboxStatus();
      const trackedBefore = [client.proc.pid, ...listDescendantPids(client.proc.pid)];
      const started = performance.now();

      // Close MCP stdin EOF without manually closing browser tabs.
      client.closeStdin();

      const deadline = performance.now() + POST_DISCONNECT_SETTLE_MS;
      let survivingProcs = trackedBefore.length;
      while (performance.now() < deadline) {
        const live = new Set<number>([client.proc.pid, ...listDescendantPids(client.proc.pid)]);
        for (const pid of trackedBefore) {
          live.add(pid);
        }
        survivingProcs = Array.from(live).filter((pid) => isPidAlive(pid)).length;
        if (survivingProcs === 0) {
          break;
        }
        await Bun.sleep(50);
      }

      const cleanupMs = round(performance.now() - started, 2);
      const report: BridgeCleanupReport = {
        arm,
        ...(version !== undefined ? { armVersion: version } : {}),
        measuredAt: new Date().toISOString(),
        sandboxStatus,
        tabsBeforeExit: null,
        survivingTabsAfterDisconnect: survivingProcs === 0 ? 0 : null,
        survivingSessionsAfterDisconnect: null,
        survivingProcessesAfterDisconnect: survivingProcs,
        cleanupMs,
        peakRssMiB,
        notes:
          survivingProcs === 0
            ? "Ephemeral stdio MCP process model: unmodified stdio MCP server exited cleanly with all child Chrome processes on stdin EOF within 5000ms."
            : `Ephemeral stdio MCP process model: ${survivingProcs} process(es) survived 5000ms after MCP stdin EOF; forcefully reaped during final harness teardown.`,
      };

      await forceKillTree([
        client.proc.pid,
        ...trackedBefore,
        ...listDescendantPids(client.proc.pid),
      ]);
      return report;
    },
    async dispose(): Promise<void> {
      if (disposed) {
        return;
      }
      disposed = true;
      client.closeStdin();
      await forceKillTree([client.proc.pid, ...listDescendantPids(client.proc.pid)]);
      rmSync(tempHome, { recursive: true, force: true });
    },
  };
}

export interface StartBridgeServerOptions {
  readonly backend: BridgeArmBackend;
  readonly socketPath: string;
  readonly telemetryPath: string;
  readonly cleanupOutPath?: string;
  readonly onShutdown?: () => void;
}

export interface BridgeServerHandle {
  readonly socketPath: string;
  readonly arm: AgentBenchBridgeArm;
  close(): Promise<void>;
}

/**
 * Start a private `0600` Unix domain socket bridge server wrapping any `BridgeArmBackend`
 * and writing structured NDJSON telemetry for every tool call.
 */
export async function startBridgeSocketServer(
  options: StartBridgeServerOptions,
): Promise<BridgeServerHandle> {
  const { backend, socketPath, telemetryPath, cleanupOutPath, onShutdown } = options;
  const socketBytes = Buffer.byteLength(socketPath, "utf8");
  if (socketBytes === 0 || socketBytes > MAX_UNIX_SOCKET_PATH_BYTES) {
    throw new Error(
      `Unix socket path must be 1..${MAX_UNIX_SOCKET_PATH_BYTES} UTF-8 bytes (got ${socketBytes})`,
    );
  }

  mkdirSync(dirname(socketPath), { recursive: true });
  mkdirSync(dirname(telemetryPath), { recursive: true });
  if (existsSync(socketPath)) {
    unlinkSync(socketPath);
  }

  let seq = 0;
  let peakRssMiB = measureTreeRssMiB(backend.getTrackedRootPids());
  let requestChain: Promise<void> = Promise.resolve();
  let shuttingDown = false;

  const appendTelemetry = (event: BridgeTelemetryEvent): void => {
    appendFileSync(telemetryPath, `${JSON.stringify(event)}\n`, { mode: 0o600 });
  };

  const handleParsedRequest = async (req: BridgeRequest): Promise<BridgeResponse> => {
    seq += 1;
    const callSeq = seq;
    const reqChars = JSON.stringify(req).length;
    const started = performance.now();

    if (req.action === "shutdown") {
      shuttingDown = true;
      const rssNow = measureTreeRssMiB(backend.getTrackedRootPids());
      peakRssMiB = Math.max(peakRssMiB, rssNow);
      const cleanup = await backend.shutdown(peakRssMiB);
      if (cleanupOutPath !== undefined) {
        mkdirSync(dirname(cleanupOutPath), { recursive: true });
        writeFileSync(cleanupOutPath, `${JSON.stringify(cleanup, null, 2)}\n`, { mode: 0o600 });
      }
      const latencyMs = round(performance.now() - started, 2);
      appendTelemetry({
        seq: callSeq,
        timestamp: new Date().toISOString(),
        arm: backend.arm,
        action: "shutdown",
        requestChars: reqChars,
        responseTextChars: JSON.stringify(cleanup).length,
        approxResponseTokens: approxTokens(JSON.stringify(cleanup)),
        latencyMs,
        isError: false,
        savedImages: [],
        rssMiB: peakRssMiB,
      });
      return {
        ok: true,
        arm: backend.arm,
        action: "shutdown",
        latencyMs,
        cleanup,
      };
    }

    try {
      const result = await backend.handleRequest(req, callSeq);
      const latencyMs = round(performance.now() - started, 2);
      const rssNow = measureTreeRssMiB(backend.getTrackedRootPids());
      peakRssMiB = Math.max(peakRssMiB, rssNow);
      const text = result.output ?? result.error ?? "";
      const savedImages = result.savedImages ?? [];
      appendTelemetry({
        seq: callSeq,
        timestamp: new Date().toISOString(),
        arm: backend.arm,
        action: req.action,
        ...(req.name !== undefined ? { toolName: req.name } : {}),
        requestChars: reqChars,
        responseTextChars: text.length,
        approxResponseTokens: approxTokens(text),
        latencyMs,
        isError: !result.ok,
        ...(result.error !== undefined ? { errorMessage: result.error } : {}),
        savedImages,
        rssMiB: rssNow,
      });
      return {
        ok: result.ok,
        arm: backend.arm,
        action: req.action,
        latencyMs,
        ...(result.output !== undefined ? { output: result.output } : {}),
        ...(result.data !== undefined ? { data: result.data } : {}),
        ...(result.error !== undefined ? { error: result.error } : {}),
        ...(savedImages.length > 0 ? { savedImages } : {}),
      };
    } catch (error) {
      const latencyMs = round(performance.now() - started, 2);
      const message = error instanceof Error ? error.message : String(error);
      const rssNow = measureTreeRssMiB(backend.getTrackedRootPids());
      peakRssMiB = Math.max(peakRssMiB, rssNow);
      appendTelemetry({
        seq: callSeq,
        timestamp: new Date().toISOString(),
        arm: backend.arm,
        action: req.action,
        ...(req.name !== undefined ? { toolName: req.name } : {}),
        requestChars: reqChars,
        responseTextChars: message.length,
        approxResponseTokens: approxTokens(message),
        latencyMs,
        isError: true,
        errorMessage: message,
        savedImages: [],
        rssMiB: rssNow,
      });
      return {
        ok: false,
        arm: backend.arm,
        action: req.action,
        latencyMs,
        error: message,
      };
    }
  };

  const server: Server = createServer((socket: Socket) => {
    let buf = "";
    socket.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl === -1) {
        return;
      }
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);

      requestChain = requestChain.then(async () => {
        let resp: BridgeResponse;
        try {
          const parsed: unknown = JSON.parse(line);
          if (!isRecord(parsed) || typeof parsed.action !== "string") {
            resp = {
              ok: false,
              arm: backend.arm,
              action: "execute",
              latencyMs: 0,
              error: "invalid JSON bridge request: missing action",
            };
          } else {
            resp = await handleParsedRequest(parsed as unknown as BridgeRequest);
          }
        } catch (err) {
          resp = {
            ok: false,
            arm: backend.arm,
            action: "execute",
            latencyMs: 0,
            error: err instanceof Error ? err.message : String(err),
          };
        }

        await new Promise<void>((resolveWrite) => {
          socket.end(`${JSON.stringify(resp)}\n`, () => resolveWrite());
        });

        if (shuttingDown) {
          await close();
          onShutdown?.();
        }
      });
    });
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(socketPath, () => {
      try {
        chmodSync(socketPath, 0o600);
        resolveListen();
      } catch (err) {
        rejectListen(err instanceof Error ? err : new Error(String(err)));
      }
    });
  });

  let closePromise: Promise<void> | null = null;
  const close = async (): Promise<void> => {
    if (closePromise !== null) {
      await closePromise;
      return;
    }
    closePromise = (async () => {
      await new Promise<void>((resolveClose) => {
        server.close(() => resolveClose());
      });
      if (existsSync(socketPath)) {
        try {
          unlinkSync(socketPath);
        } catch {
          // Ignore already-unlinked socket.
        }
      }
      await backend.dispose();
    })();
    await closePromise;
  };

  return {
    socketPath,
    arm: backend.arm,
    close,
  };
}

export interface CreateArmBridgeOptions {
  readonly arm: AgentBenchBridgeArm;
  readonly socketPath: string;
  readonly artifactsDir: string;
  readonly telemetryPath: string;
  readonly peerDir?: string;
  readonly playwriterExtDir?: string;
  readonly relayPort?: number;
  readonly cleanupOutPath?: string;
  readonly onShutdown?: () => void;
}

/**
 * Launch the requested real browser tool bridge (`oxi`, `playwriter-ext`, `playwriter-direct`,
 * `playwright-mcp`, or `chrome-devtools-mcp`) bound to a `0600` Unix domain socket.
 */
export async function launchArmBridge(
  options: CreateArmBridgeOptions,
): Promise<BridgeServerHandle> {
  mkdirSync(options.artifactsDir, { recursive: true });
  const peerDir = (options.peerDir ?? process.env.PEER_BENCH_DIR ?? "").trim();
  const playwriterExtDir = (
    options.playwriterExtDir ??
    process.env.PLAYWRITER_EXT_DIR ??
    ""
  ).trim();
  const relayPort = options.relayPort ?? DEFAULT_PLAYWRITER_RELAY_PORT;

  let backend: BridgeArmBackend;
  switch (options.arm) {
    case "oxi":
      backend = await createOxiBackend(options.artifactsDir);
      break;
    case "playwriter-ext":
      backend = await createPlaywriterExtBackend(
        options.artifactsDir,
        peerDir,
        playwriterExtDir,
        relayPort,
      );
      break;
    case "playwriter-direct":
      backend = await createPlaywriterDirectBackend(options.artifactsDir, peerDir);
      break;
    case "playwright-mcp":
      backend = await createStdioMcpBackend("playwright-mcp", options.artifactsDir, peerDir);
      break;
    case "chrome-devtools-mcp":
      backend = await createStdioMcpBackend("chrome-devtools-mcp", options.artifactsDir, peerDir);
      break;
  }

  return await startBridgeSocketServer({
    backend,
    socketPath: options.socketPath,
    telemetryPath: options.telemetryPath,
    ...(options.cleanupOutPath !== undefined ? { cleanupOutPath: options.cleanupOutPath } : {}),
    ...(options.onShutdown !== undefined ? { onShutdown: options.onShutdown } : {}),
  });
}

export type { BridgeAction };
