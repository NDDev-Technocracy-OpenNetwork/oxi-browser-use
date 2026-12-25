// SPDX-License-Identifier: Apache-2.0

// Starts the real host binary, the built extension, and a sandboxed Chrome in a temporary home.
// Nothing here simulates a component, and nothing outside the temporary home is touched.

import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type BrowserContext, chromium, type Page, type Worker } from "playwright-core";
import { assertSandboxedChromiumLaunch } from "../security.ts";
import { connectSessionOverUnixSocket, type ExecutorSession } from "../session.ts";

const REPO_ROOT = join(import.meta.dir, "../../../..");
const EXTENSION_DIST = join(REPO_ROOT, "packages/extension/dist");
const HOST_MANIFEST = "NativeMessagingHosts/ai.nddev.oxi.browser_use.json";
const DEVICE = "e2e-device";
const WAIT_TIMEOUT_MS = 20_000;
/**
 * A centrally managed Chrome first tries to enroll, for over a minute without a network. Tests do
 * not bypass that policy, so they wait.
 */
export const LAUNCH_TIMEOUT_MS = 180_000;

export type JsonObject = Record<string, unknown>;

/** Only the full Chrome builds load extensions; the first installed one is used. */
const CHROME_BUILDS = [
  {
    executable: "/opt/google/chrome-beta/chrome",
    channel: "chrome-beta",
    config: "google-chrome-beta",
  },
  { executable: "/opt/google/chrome/chrome", channel: "chrome", config: "google-chrome" },
] as const;

export interface LiveTab {
  readonly id: number;
  readonly groupId: number;
  readonly url: string;
}

export interface LiveGroup {
  readonly id: number;
  readonly title: string;
  readonly color: string;
}

export interface OpenedSession {
  readonly sessionId: string;
  readonly digest: string;
  readonly socketPath: string;
  readonly token: string;
}

export interface CredentialResolverOption {
  readonly command: string;
  readonly args?: readonly string[];
  readonly timeoutMs?: number;
}

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function objects(value: unknown): JsonObject[] {
  return Array.isArray(value) ? value.filter(isObject) : [];
}

/** Poll until `probe` returns something other than `undefined`. */
export async function waitFor<T>(
  what: string,
  probe: () => Promise<T | undefined> | T | undefined,
  timeoutMs = WAIT_TIMEOUT_MS,
): Promise<T> {
  const deadline = performance.now() + timeoutMs;
  for (;;) {
    const value = await probe();
    if (value !== undefined) {
      return value;
    }
    if (performance.now() > deadline) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await Bun.sleep(50);
  }
}

/** Without developer mode Chrome disables an unpacked extension as soon as it reloads. */
async function enableDeveloperMode(context: BrowserContext): Promise<void> {
  const page = await context.newPage();
  try {
    await page.goto("chrome://extensions");
    await page.evaluate(
      "chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true })",
    );
  } finally {
    await page.close();
  }
}

function hostBinary(): string {
  const configured = process.env.OXI_E2E_BIN;
  if (configured !== undefined) {
    return configured;
  }
  const metadata = Bun.spawnSync(
    ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
    { cwd: REPO_ROOT },
  );
  const { target_directory: target } = JSON.parse(metadata.stdout.toString()) as {
    target_directory: string;
  };
  return join(target, "debug/oxi-browser-use");
}

/** One Chrome process with its own profile and the built extension. */
export class ChromeProfile {
  readonly context: BrowserContext;
  readonly extensionId: string;
  readonly userDataDir: string;
  profileKey = "";

  private constructor(context: BrowserContext, extensionId: string, userDataDir: string) {
    this.context = context;
    this.extensionId = extensionId;
    this.userDataDir = userDataDir;
  }

  static async launch(stack: IntegratedStack, name: string): Promise<ChromeProfile> {
    const userDataDir = join(stack.root, name);
    const args = [
      "--enable-unsafe-extension-debugging",
      // Hermetic: only the local fixtures resolve, so policies of the machine load nothing.
      "--host-resolver-rules=MAP widget.example 127.0.0.1 , MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
    ];
    assertSandboxedChromiumLaunch({ chromiumSandbox: true, args });
    const context = await chromium.launchPersistentContext(userDataDir, {
      executablePath: stack.chrome.executable,
      chromiumSandbox: true,
      headless: process.env.DISPLAY === undefined,
      ignoreDefaultArgs: ["--disable-extensions"],
      args,
      env: stack.env,
      viewport: null,
      timeout: LAUNCH_TIMEOUT_MS,
    });
    try {
      const browser = context.browser();
      if (browser === null) {
        throw new Error("persistent context exposes no browser");
      }
      await enableDeveloperMode(context);
      const cdp = await browser.newBrowserCDPSession();
      // `--load-extension` is ignored by branded Chrome builds.
      const send = cdp.send.bind(cdp) as (method: string, params: object) => Promise<unknown>;
      const loaded = await send("Extensions.loadUnpacked", { path: EXTENSION_DIST });
      if (!isObject(loaded) || typeof loaded.id !== "string") {
        throw new Error("Chrome did not load the extension");
      }
      const profile = new ChromeProfile(context, loaded.id, userDataDir);
      await profile.assertSandboxed();
      return profile;
    } catch (error) {
      await context.close();
      throw error;
    }
  }

  private async assertSandboxed(): Promise<void> {
    const page = await this.context.newPage();
    try {
      await page.goto("chrome://sandbox");
      const report = await page.locator("body").innerText();
      if (!report.includes("You are adequately sandboxed")) {
        throw new Error(`Chrome runs without its sandbox: ${report}`);
      }
    } finally {
      await page.close();
    }
  }

  /** The service worker is replaced when the extension reloads. */
  async worker(): Promise<Worker> {
    return waitFor("extension service worker", () =>
      this.context.serviceWorkers().find((worker) => worker.url().includes(this.extensionId)),
    );
  }

  /** Evaluate an expression in the extension, which sees the real tab strip. */
  async inExtension(expression: string): Promise<unknown> {
    return (await this.worker()).evaluate(expression);
  }

  async tabs(): Promise<LiveTab[]> {
    return (await this.inExtension(
      "chrome.tabs.query({}).then((all) => all.map(({ id, groupId, url }) => ({ id, groupId, url })))",
    )) as LiveTab[];
  }

  async groups(): Promise<LiveGroup[]> {
    return (await this.inExtension(
      "chrome.tabGroups.query({}).then((all) => all.map(({ id, title, color }) => ({ id, title, color })))",
    )) as LiveGroup[];
  }

  async withPopup<T>(use: (popup: Page) => Promise<T>): Promise<T> {
    const popup = await this.context.newPage();
    try {
      await popup.goto(`chrome-extension://${this.extensionId}/popup.html`);
      return await use(popup);
    } finally {
      await popup.close();
    }
  }

  async selectTelemetry(mode: "off" | "standard" | "full"): Promise<void> {
    await this.withPopup(async (popup) => {
      await popup.locator("#telemetry").selectOption(mode);
      await waitFor("telemetry choice", async () =>
        (await popup.locator("#telemetry").inputValue()) === mode ? true : undefined,
      );
    });
  }

  async close(): Promise<void> {
    await this.context.close();
  }
}

/** Temporary home with the host installation shared by all profiles of a test run. */
export class IntegratedStack {
  readonly root: string;
  readonly binary: string;
  readonly env: Record<string, string>;
  readonly chrome: (typeof CHROME_BUILDS)[number];
  private readonly profiles: ChromeProfile[] = [];

  constructor() {
    const chrome = CHROME_BUILDS.find(({ executable }) => existsSync(executable));
    if (chrome === undefined) {
      throw new Error("no Chrome Beta or Chrome installation found");
    }
    this.chrome = chrome;
    this.binary = hostBinary();
    for (const [path, hint] of [
      [this.binary, "cargo build --bin oxi-browser-use"],
      [join(EXTENSION_DIST, "background.js"), "bun run build"],
    ] as const) {
      if (!existsSync(path)) {
        throw new Error(`${path} is missing; run: ${hint}`);
      }
    }
    // A short path keeps the sockets inside `sun_path`.
    this.root = realpathSync(mkdtempSync(join(tmpdir(), "oxi-e2e-")));
    this.env = {
      HOME: this.root,
      PATH: "/usr/bin:/bin",
      LANG: "C.UTF-8",
      TMPDIR: this.root,
      // Keeps Chrome away from the message bus of the logged-in user.
      DBUS_SESSION_BUS_ADDRESS: "disabled:",
      OXI_BROWSER_USE_CONFIG_DIR: join(this.root, "cfg"),
      OXI_BROWSER_USE_STATE_DIR: join(this.root, "st"),
      OXI_BROWSER_USE_RUNTIME_DIR: join(this.root, "run"),
    };
    for (const name of ["DISPLAY", "XAUTHORITY"] as const) {
      const value = process.env[name];
      if (value !== undefined) {
        this.env[name] = value;
      }
    }
    this.writeConfig(300_000);
  }

  writePrivate(name: string, text: string): string {
    const path = join(this.root, "cfg", name);
    mkdirSync(join(this.root, "cfg"), { recursive: true, mode: 0o700 });
    writeFileSync(path, text, { mode: 0o600 });
    chmodSync(path, 0o600);
    return path;
  }

  writeResolverScript(name: string, body: string): string {
    const dir = join(this.root, "cfg", "resolvers");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
    const path = join(dir, name);
    writeFileSync(path, body, { mode: 0o700 });
    chmodSync(path, 0o700);
    return path;
  }

  writeConfig(idleTimeoutMs: number, credentialResolver?: CredentialResolverOption): void {
    const lines = [
      `device = "${DEVICE}"`,
      "[settings]",
      'telemetry_mode = "full"',
      `idle_timeout_ms = ${idleTimeoutMs}`,
      'protected_domains = ["localhost"]',
    ];
    if (credentialResolver !== undefined) {
      lines.push("[credential_resolver]");
      lines.push(`command = ${JSON.stringify(credentialResolver.command)}`);
      if (credentialResolver.args !== undefined && credentialResolver.args.length > 0) {
        lines.push(`args = ${JSON.stringify(credentialResolver.args)}`);
      }
      if (credentialResolver.timeoutMs !== undefined) {
        lines.push(`timeout_ms = ${credentialResolver.timeoutMs}`);
      }
    }
    lines.push("");
    this.writePrivate("config.toml", lines.join("\n"));
  }

  /** Fleet file whose only device is the daemon of this stack. */
  writeFleet(): string {
    return this.writePrivate(
      "fleet.toml",
      [
        "[fleet]",
        'local_device = "hub"',
        "[[fleet.devices]]",
        `device_id = "${DEVICE}"`,
        "[fleet.devices.transport]",
        'kind = "local_unix"',
        `socket_path = "${join(this.root, "run/daemon.sock")}"`,
        "[caller_policy]",
        'owned_hosts = ["hub"]',
        "",
      ].join("\n"),
    );
  }

  spawn(args: readonly string[]): Bun.Subprocess<"pipe", "pipe", "pipe"> {
    return Bun.spawn([this.binary, ...args], {
      env: this.env,
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
  }

  /** Run a CLI command and return its JSON, which describes the error after a failure. */
  async cli(...args: string[]): Promise<JsonObject> {
    const child = this.spawn(["--json", ...args]);
    child.stdin.end();
    const [stdout, stderr] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
    ]);
    await child.exited;
    if (stdout.trim() === "") {
      throw new Error(`${args[0] ?? ""} printed nothing: ${stderr}`);
    }
    const parsed: unknown = JSON.parse(stdout);
    if (!isObject(parsed)) {
      throw new Error("CLI printed no JSON object");
    }
    return parsed;
  }

  async startDaemon(): Promise<void> {
    Bun.spawn([this.binary, "daemon"], {
      env: this.env,
      stdin: "ignore",
      stdout: "ignore",
      stderr: "inherit",
    });
    await waitFor("daemon", async () =>
      (await this.cli("status")).type === "status" ? true : undefined,
    );
  }

  async stopDaemon(signal: "SIGTERM" | "SIGKILL"): Promise<void> {
    const pid = await this.daemonPid();
    process.kill(pid, signal);
    await waitFor("daemon exit", () => (isRunning(pid) ? undefined : true));
  }

  /** The process that owns the socket, no matter whether a test or a bridge started it. */
  async daemonPid(): Promise<number> {
    const reply = await firstLine(join(this.root, "run/daemon.sock"), '{"type":"daemon_info"}\n');
    const info: unknown = JSON.parse(reply);
    if (!isObject(info) || typeof info.pid !== "number") {
      throw new Error("daemon did not describe itself");
    }
    return info.pid;
  }

  /** Start Chrome, install the host for it, and consent in the popup as an owner would. */
  async addProfile(name: string): Promise<ChromeProfile> {
    const known = new Set((await this.targets()).map(({ key }) => key));
    const profile = await ChromeProfile.launch(this, name);
    this.profiles.push(profile);
    await this.cli(
      "install",
      "--browser",
      this.chrome.channel,
      "--extension-id",
      profile.extensionId,
    );
    // With an explicit user data directory Chrome looks for host manifests inside it.
    const installed = join(this.root, ".config", this.chrome.config, HOST_MANIFEST);
    cpSync(installed, join(profile.userDataDir, HOST_MANIFEST));
    await profile.withPopup(async (popup) => {
      await popup.locator("#accept").click();
      await popup.locator("#status[data-state=ready]").waitFor({ timeout: WAIT_TIMEOUT_MS });
    });
    const added = await waitFor("registration", async () =>
      (await this.targets()).find(({ key, ready }) => ready && !known.has(key)),
    );
    profile.profileKey = added.key;
    return profile;
  }

  async targets(): Promise<
    { key: string; browser: unknown; device: unknown; ready: boolean; status: JsonObject }[]
  > {
    return objects((await this.cli("targets", "list")).targets).map((status) => {
      const target = isObject(status.target) ? status.target : {};
      return {
        key: String(target.profile),
        browser: target.browser,
        device: target.device,
        ready: status.ready === true,
        status,
      };
    });
  }

  async status(profile: ChromeProfile): Promise<JsonObject> {
    const found = (await this.targets()).find(({ key }) => key === profile.profileKey);
    if (found === undefined) {
      throw new Error("profile is not registered");
    }
    return found.status;
  }

  async waitReady(profile: ChromeProfile): Promise<void> {
    await waitFor(
      "reconnected profile",
      async () =>
        (await this.targets()).some(({ key, ready }) => ready && key === profile.profileKey)
          ? true
          : undefined,
      45_000,
    );
  }

  targetArgs(profile: ChromeProfile): string[] {
    return ["--browser", this.chrome.channel, "--profile", profile.profileKey, "--device", DEVICE];
  }

  target(profile: ChromeProfile): JsonObject {
    return { device: DEVICE, browser: this.chrome.channel, profile: profile.profileKey };
  }

  async open(profile: ChromeProfile, label: string): Promise<OpenedSession> {
    const target = this.targetArgs(profile);
    const opened = await this.cli("session", "new", "--cdp", "--label", label, ...target);
    if (!isObject(opened.cdp)) {
      throw new Error(`session was not opened: ${JSON.stringify(opened.error)}`);
    }
    return {
      sessionId: String(opened.session_id),
      digest: String(opened.recovery_digest),
      socketPath: String(opened.cdp.socket_path),
      token: String(opened.cdp.path).replace("/session/", ""),
    };
  }

  async closeSession(profile: ChromeProfile, session: OpenedSession): Promise<JsonObject> {
    const proof = [session.sessionId, "--digest", session.digest];
    return this.cli("session", "close", ...proof, ...this.targetArgs(profile));
  }

  async ownedTabs(session: OpenedSession): Promise<number[]> {
    const ownership = await this.cli("session", "ownership", session.sessionId);
    const ids = ownership.owned_tab_ids;
    return Array.isArray(ids) ? ids.map(Number) : [];
  }

  connect(session: OpenedSession): Promise<ExecutorSession> {
    return connectSessionOverUnixSocket({
      socketPath: session.socketPath,
      sessionToken: session.token,
      artifactsDir: join(this.root, "artifacts"),
    });
  }

  /** Everything the local diagnostic journal holds. */
  journal(): string {
    const dir = join(this.root, "st/diagnostics");
    if (!existsSync(dir)) {
      return "";
    }
    const files = readdirSync(dir).toSorted();
    return files.map((file) => readFileSync(join(dir, file), "utf8")).join("");
  }

  async dispose(): Promise<void> {
    await Promise.allSettled(this.profiles.map((profile) => profile.close()));
    // A bridge starts a daemon of its own when it finds none.
    await this.stopDaemon("SIGTERM").catch(() => undefined);
    rmSync(this.root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

/** Status line of a WebSocket upgrade sent to a session socket with extra headers. */
export async function upgradeStatus(
  socketPath: string,
  path: string,
  headers: readonly string[],
): Promise<string> {
  const request = [
    `GET ${path} HTTP/1.1`,
    "Host: localhost",
    "Upgrade: websocket",
    "Connection: Upgrade",
    `Sec-WebSocket-Key: ${Buffer.alloc(16, 1).toString("base64")}`,
    "Sec-WebSocket-Version: 13",
    ...headers,
    "",
    "",
  ];
  return (await firstLine(socketPath, request.join("\r\n"))).trimEnd();
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function firstLine(socketPath: string, request: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ path: socketPath });
    let received = "";
    socket.setTimeout(5_000, () => {
      socket.destroy(new Error("no answer on the socket"));
    });
    socket.on("connect", () => {
      socket.write(request);
    });
    socket.on("data", (chunk) => {
      received += chunk.toString("latin1");
      if (received.includes("\n")) {
        resolve(received.slice(0, received.indexOf("\n")));
        socket.destroy();
      }
    });
    socket.on("error", reject);
    socket.on("close", () => {
      reject(new Error("socket closed without an answer"));
    });
  });
}
