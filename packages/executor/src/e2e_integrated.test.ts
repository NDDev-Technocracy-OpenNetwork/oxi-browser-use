// SPDX-License-Identifier: Apache-2.0

// End-to-end tests of the whole product: CLI, daemon, native bridge, built extension, sandboxed
// Chrome, and executor. They need a display and a Chrome installation, so they run only with
// `OXI_E2E=1` (`just e2e`). Missing prerequisites fail there instead of skipping silently.

import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { createConnection } from "node:net";
import { join } from "node:path";
import {
  buildMinimalExecutorEnv,
  captureAccessibilitySnapshot,
  captureCleanScreenshot,
  refToLocator,
  screenshotWithAccessibilityLabels,
} from "./index.ts";
import {
  type ChromeProfile,
  IntegratedStack,
  isObject,
  type JsonObject,
  LAUNCH_TIMEOUT_MS,
  type OpenedSession,
  objects,
  upgradeStatus,
  waitFor,
} from "./testing/integrated-stack.ts";

const NO_GROUP = -1;
const APP_COLOR = [18, 160, 92] as const;
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function percentile(values: readonly number[], p: number): number {
  if (values.length === 0) {
    return 0;
  }
  const sorted = values.toSorted((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx] ?? 0;
}

function maskedClientFrame(opcode: number, payload: Buffer): Buffer {
  const mask = randomBytes(4);
  const len = payload.length;
  const header = Buffer.alloc(len < 126 ? 6 : 8);
  header[0] = 0x80 | (opcode & 0x0f);
  let offset = 2;
  if (len < 126) {
    header[1] = 0x80 | len;
  } else {
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
    offset = 4;
  }
  mask.copy(header, offset);
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    masked[i] = (payload[i] ?? 0) ^ (mask[i & 3] ?? 0);
  }
  return Buffer.concat([header, masked]);
}

/** Connect directly to a session's Unix CDP socket, verify one command, and close with `code`. */
async function connectAndCloseWithCode(
  socketPath: string,
  token: string,
  code: number,
  reason = "task_done",
): Promise<void> {
  const key = randomBytes(16).toString("base64");
  const expectedAccept = createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
  await new Promise<void>((resolve, reject) => {
    const socket = createConnection({ path: socketPath });
    let buf = Buffer.alloc(0);
    let upgraded = false;
    let closedSent = false;
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("raw CDP WebSocket test helper timed out"));
    }, 10_000);
    const done = (err?: Error): void => {
      clearTimeout(timer);
      if (err !== undefined) {
        reject(err);
      } else {
        resolve();
      }
    };
    socket.on("connect", () => {
      socket.write(
        [
          `GET /session/${token} HTTP/1.1`,
          "Host: localhost",
          "Upgrade: websocket",
          "Connection: Upgrade",
          `Sec-WebSocket-Key: ${key}`,
          "Sec-WebSocket-Version: 13",
          "",
          "",
        ].join("\r\n"),
      );
    });
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const end = buf.indexOf("\r\n\r\n");
        if (end === -1) {
          return;
        }
        const headers = buf.subarray(0, end).toString("utf8");
        buf = buf.subarray(end + 4);
        if (!headers.startsWith("HTTP/1.1 101") || !headers.includes(expectedAccept)) {
          socket.destroy();
          done(new Error(`unexpected WS upgrade response: ${headers}`));
          return;
        }
        upgraded = true;
        const probe = Buffer.from(JSON.stringify({ id: 1, method: "Browser.getVersion" }), "utf8");
        socket.write(maskedClientFrame(0x1, probe));
      }
      if (upgraded && !closedSent && buf.length >= 2) {
        // Any reply frame confirms the relay is actively bound to this executor.
        closedSent = true;
        const reasonBytes = Buffer.from(reason, "utf8");
        const closePayload = Buffer.alloc(2 + reasonBytes.length);
        closePayload.writeUInt16BE(code, 0);
        reasonBytes.copy(closePayload, 2);
        socket.write(maskedClientFrame(0x8, closePayload));
        socket.end();
      }
    });
    socket.on("close", () => {
      if (closedSent) {
        done();
      } else {
        done(new Error("WebSocket closed before sending close code"));
      }
    });
    socket.on("error", (err) => {
      if (closedSent) {
        done();
      } else {
        done(err);
      }
    });
  });
}

function toOpenedSession(reply: JsonObject): OpenedSession {
  if (!isObject(reply.cdp)) {
    throw new Error(`owner tab attach failed: ${JSON.stringify(reply)}`);
  }
  return {
    sessionId: String(reply.session_id),
    digest: String(reply.recovery_digest),
    socketPath: String(reply.cdp.socket_path),
    token: String(reply.cdp.path).replace("/session/", ""),
  };
}

function page(title: string, body: string): Response {
  const [r, g, b] = APP_COLOR;
  return new Response(
    `<!doctype html><html lang="en"><head><title>${title}</title>
<style>body{margin:0;padding:120px 24px;background:rgb(${r},${g},${b});font:16px sans-serif}</style>
</head><body><main>${body}</main></body></html>`,
    { headers: { "content-type": "text/html", "set-cookie": "visited=yes; Path=/" } },
  );
}

interface Fixtures {
  readonly url: string;
  /** Addresses of the pages that ran the init script of the isolation test. */
  readonly beacons: string[];
  /** Pages served under the protected name of this server. */
  readonly protectedLoads: { count: number };
  /** Cross-origin iframe documents served by this server. */
  readonly iframeSecretLoads: { count: number };
  stop(): Promise<void>;
}

function startFixtures(): Fixtures {
  const beacons: string[] = [];
  const protectedLoads = { count: 0 };
  const iframeSecretLoads = { count: 0 };
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const { pathname, searchParams, port, hostname } = new URL(request.url);
      protectedLoads.count += hostname === "localhost" && pathname === "/app" ? 1 : 0;
      if (pathname === "/beacon") {
        beacons.push(searchParams.get("from") ?? "");
        return new Response(null, { status: 204 });
      }
      if (pathname === "/redirect") {
        return Response.redirect(`http://localhost:${port}/app`);
      }
      if (pathname === "/redirect-owner") {
        return Response.redirect(`http://127.0.0.1:${port}/owner`);
      }
      if (pathname === "/iframe-secret") {
        iframeSecretLoads.count += 1;
        return page("Cross-origin iframe", "<h1>Cross-Origin Secret Token 9482</h1>");
      }
      if (pathname === "/owner") {
        return page("Owner page", "<h1>Private notes of the owner</h1>");
      }
      if (pathname === "/popup-test") {
        return page(
          "Popup test",
          `<h1>Popup lifecycle</h1>
<button id="open-blank" onclick="window.open('', '_blank')">Open blank popup</button>
<button id="open-blank-window" onclick="window.open('', '', 'popup=yes,width=360,height=260')">Open blank popup window</button>
<button id="open-delayed" onclick="window.open('/app?delayed=1', '_blank')">Open delayed popup</button>`,
        );
      }
      return page(
        "Agent app",
        `<h1>Orders</h1><label>Customer <input id="name"></label>
<button onclick="document.querySelector('output').textContent='Saved '+document.querySelector('#name').value">Save order</button>
<output role="status"></output>`,
      );
    },
  });
  return {
    url: `http://127.0.0.1:${server.port}`,
    beacons,
    protectedLoads,
    iframeSecretLoads,
    stop: () => server.stop(true),
  };
}

describe.skipIf(process.env.OXI_E2E !== "1")("integrated stack in a real sandboxed Chrome", () => {
  let fixtures: ReturnType<typeof startFixtures>;
  let stack: IntegratedStack;
  let chrome: ChromeProfile;
  let ownerTab: number;
  const cleanupLatencies: { scenario: string; ms: number }[] = [];

  function recordLatency(scenario: string, startedMs: number): number {
    const ms = Math.round((performance.now() - startedMs) * 10) / 10;
    cleanupLatencies.push({ scenario, ms });
    return ms;
  }

  beforeAll(async () => {
    fixtures = startFixtures();
    stack = new IntegratedStack();
    await stack.startDaemon();
    chrome = await stack.addProfile("profile-a");
    const owner = await chrome.context.newPage();
    await owner.goto(`${fixtures.url}/owner`);
    const tab = (await chrome.tabs()).find(({ url }) => url.endsWith("/owner"));
    ownerTab = tab?.id ?? 0;
    expect(ownerTab).toBeGreaterThan(0);
  }, LAUNCH_TIMEOUT_MS + 30_000);

  afterAll(async () => {
    if (cleanupLatencies.length > 0) {
      const samples = cleanupLatencies.map(({ ms }) => ms);
      const p50 = percentile(samples, 50);
      const p95 = percentile(samples, 95);
      console.info(
        `[oxi-e2e-cleanup-latency] count=${samples.length} p50=${p50.toFixed(1)}ms p95=${p95.toFixed(1)}ms samples=${JSON.stringify(cleanupLatencies)}`,
      );
    }
    await stack?.dispose();
    await fixtures?.stop();
  }, 60_000);

  // Whatever a session does or however it ends, the tab of the owner stays as it was.
  afterEach(async () => {
    const owner = (await chrome.tabs()).find(({ id }) => id === ownerTab);
    expect(owner).toEqual({ id: ownerTab, groupId: NO_GROUP, url: `${fixtures.url}/owner` });
  });

  async function expectGone(tabIds: readonly number[], profile = chrome): Promise<void> {
    expect(tabIds.length).toBeGreaterThan(0);
    await waitFor("tab removal", async () => {
      const live = new Set((await profile.tabs()).map(({ id }) => id));
      return tabIds.some((id) => live.has(id)) ? undefined : true;
    });
    expect(await profile.groups()).toEqual([]);
  }

  test("registers the profile under the release channel of the running browser", async () => {
    const { target, state } = await stack.status(chrome);
    // The extension itself can only say `chrome`; the bridge knows better.
    expect(target).toEqual({ ...stack.target(chrome) });
    expect(state).toBe("ready");
    const worker = await chrome.worker();
    const brands = await worker.evaluate("navigator.userAgentData.brands.map((b) => b.brand)");
    expect(brands).toContain("Google Chrome");
  });

  test("opens a tab group, drives it with Playwright, and closes it with proof", async () => {
    await chrome.inExtension(`(() => {
      globalThis.closing = [];
      chrome.tabs.onUpdated.addListener((id, change) => {
        if (change.groupId === -1) closing.push("ungrouped " + id);
      });
      chrome.tabs.onRemoved.addListener((id) => closing.push("removed " + id));
    })()`);
    const session = await stack.open(chrome, "orders");
    const [first] = await stack.ownedTabs(session);
    const groups = await chrome.groups();
    expect(groups).toHaveLength(1);
    expect(groups[0]?.title).toStartWith("orders · ");
    expect(groups[0]?.color).toBe("blue");
    const created = (await chrome.tabs()).find(({ id }) => id === first);
    expect(created?.groupId).toBe(groups[0]?.id ?? 0);

    const executor = await stack.connect(session);
    const agent = await executor.ensurePage();
    // The browser of the agent consists of its own tabs only.
    expect(executor.browser.contexts().flatMap((context) => context.pages())).toHaveLength(1);
    await agent.goto(`${fixtures.url}/app`);

    const { refs, fullText } = await captureAccessibilitySnapshot(agent, {
      cdpSessions: executor.cdpSessions,
    });
    expect(fullText).toContain("Save order");
    expect(fullText).not.toContain("Private notes");
    const byName = (name: string): string =>
      [...refs.values()].find((entry) => entry.name.includes(name))?.ref ?? `no ${name}`;
    await refToLocator(agent, byName("Customer"), refs).fill("Ada");
    await refToLocator(agent, byName("Save order"), refs).click();
    expect(await agent.locator("output").textContent()).toBe("Saved Ada");

    const clean = await captureCleanScreenshot(agent, {
      artifactsDir: executor.artifactsDir,
      outputPath: "clean.png",
      cdpSessions: executor.cdpSessions,
    });
    expect(clean.dprDimensionMatch).toBe(true);
    // Decoded in the browser: a blank or foreign picture has another color.
    const png = await Bun.file(join(executor.artifactsDir, "clean.png")).bytes();
    const pixel = await agent.evaluate(async (data) => {
      const bitmap = await createImageBitmap(await (await fetch(data)).blob());
      const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
      const context = canvas.getContext("2d");
      context?.drawImage(bitmap, 0, 0);
      return [...(context?.getImageData(5, 5, 1, 1).data ?? [])].slice(0, 3);
    }, `data:image/png;base64,${png.toBase64()}`);
    expect(pixel).toEqual([...APP_COLOR]);
    const labeled = await screenshotWithAccessibilityLabels(agent, {
      cdpSessions: executor.cdpSessions,
    });
    expect(labeled.badges.some(({ name }) => name.includes("Save order"))).toBe(true);
    expect(labeled.clippedBadgeCount).toBe(0);

    // A tab opened by the agent joins the group and is cleaned up with it.
    await (await executor.context.newPage()).goto(`${fixtures.url}/app`);
    const owned = await waitFor("second owned tab", async () => {
      const ids = await stack.ownedTabs(session);
      return ids.length === 2 ? ids : undefined;
    });
    const grouped = (await chrome.tabs()).filter(({ groupId }) => groupId === groups[0]?.id);
    expect(grouped.map(({ id }) => id).toSorted()).toEqual(owned.toSorted());

    await executor.close();
    expect(await stack.closeSession(chrome, session)).toEqual({
      type: "session_closed",
      session_id: session.sessionId,
      closed_tabs: 2,
      surviving_tabs: 0,
      preserved_tabs: 0,
    });
    await expectGone(owned);
    const events = (await chrome.inExtension("closing")) as string[];
    for (const id of owned) {
      const ungrouped = events.indexOf(`ungrouped ${id}`);
      expect(ungrouped).toBeGreaterThanOrEqual(0);
      expect(events.indexOf(`removed ${id}`)).toBeGreaterThan(ungrouped);
    }
  }, 60_000);

  test("refuses profile-wide cookies, protected pages, web origins, and wrong tokens", async () => {
    const session = await stack.open(chrome, "limits");
    const path = `/session/${session.token}`;
    const upgrade = (target: string, ...headers: string[]): Promise<string> =>
      upgradeStatus(session.socketPath, target, headers);
    expect(await upgrade(path, `Origin: ${fixtures.url}`)).toStartWith("HTTP/1.1 403");
    expect(await upgrade(path, "Origin: null")).toStartWith("HTTP/1.1 403");
    expect(await upgrade(`/session/${"0".repeat(32)}`)).toStartWith("HTTP/1.1 404");

    const executor = await stack.connect(session);
    const agent = await executor.ensurePage();
    await agent.goto(`${fixtures.url}/app`);
    const cdp = await executor.context.newCDPSession(agent);
    await expect(cdp.send("Network.getAllCookies")).rejects.toThrow("blocked CDP operation");
    await expect(cdp.send("Storage.getCookies")).rejects.toThrow("blocked CDP operation");
    await expect(cdp.send("Network.clearBrowserCookies")).rejects.toThrow("blocked CDP operation");
    await expect(executor.context.cookies()).rejects.toThrow("blocked CDP operation");
    await expect(
      agent.goto(`${fixtures.url.replace("127.0.0.1", "localhost")}/app`),
    ).rejects.toThrow("protected domain");
    await expect(agent.goto("chrome://version")).rejects.toThrow();
    // Refusals do not end the session.
    expect(await agent.title()).toBe("Agent app");
    await executor.close();
    const owned = await stack.ownedTabs(session);
    expect((await stack.closeSession(chrome, session)).surviving_tabs).toBe(0);
    await expectGone(owned);
  }, 60_000);

  test("keeps planted scripts out of protected pages and limits cookies to the page", async () => {
    const session = await stack.open(chrome, "isolation");
    const executor = await stack.connect(session);
    const { context } = executor;
    // Reaches the fixtures from whatever origin it runs in.
    const beacon = `${fixtures.url}/beacon?from=`;
    await context.addInitScript((target) => {
      void fetch(target + encodeURIComponent(location.href), { mode: "no-cors" });
    }, beacon);
    const elsewhere = fixtures.url.replace("127.0.0.1", "localhost");

    const fromProtected = (): string[] =>
      fixtures.beacons.filter((from) => new URL(from).hostname === "localhost");
    const [tabId] = await stack.ownedTabs(session);

    // The destination of the second one is known only after the server answered.
    for (const destination of [`${elsewhere}/app`, "/redirect"]) {
      const agent = await executor.ensurePage();
      await agent.goto(`${fixtures.url}/app`);
      await waitFor("init script", () => (fixtures.beacons.length > 0 ? true : undefined));
      const closed = agent.waitForEvent("close");
      await agent.evaluate(`location.href = "${destination}"`).catch(() => undefined);
      await closed;
      const returned = await waitFor("returned page", () => context.pages()[0]);
      expect(returned.url()).toBe("about:blank");
      expect(await stack.ownedTabs(session)).toEqual([tabId ?? 0]);
      const live = (await chrome.tabs()).find(({ id }) => id === tabId);
      expect(live?.url).toBe("about:blank");
      await Bun.sleep(200);
      expect(fromProtected()).toEqual([]);
    }

    // The returned tab is a working page again.
    const agent = await executor.ensurePage();
    await agent.goto(`${fixtures.url}/app`);
    expect(await agent.title()).toBe("Agent app");
    // A protected frame of another site does not disturb the page around it.
    const addFrame = (url: string): Promise<void> =>
      agent.evaluate((address) => {
        const frame = document.createElement("iframe");
        frame.src = address;
        document.body.append(frame);
      }, url);
    const loads = (): number => fixtures.protectedLoads.count;
    let before = loads();
    await addFrame(`${elsewhere}/app`);
    await waitFor("protected frame", () => (loads() > before ? true : undefined));

    // An ordinary frame runs the script, but not any more once it goes to a protected page.
    const widget = `${fixtures.url.replace("127.0.0.1", "widget.example")}/app`;
    await addFrame(widget);
    await waitFor("script in frame", () => (fixtures.beacons.includes(widget) ? true : undefined));
    const frame = agent.frames().find((candidate) => candidate.url() === widget);
    before = loads();
    await frame?.evaluate(`location.href = "${elsewhere}/app"`).catch(() => undefined);
    await waitFor("protected frame", () => (loads() > before ? true : undefined));
    await Bun.sleep(500);
    expect(await agent.title()).toBe("Agent app");
    expect(fromProtected()).toEqual([]);

    // Interception by the agent works, and a page that it does not concern is left alone.
    await agent.route("**/mocked", (route) => route.fulfill({ body: "mocked" }));
    expect(await agent.evaluate("fetch('/mocked').then((answer) => answer.text())")).toBe("mocked");
    await agent.unroute("**/mocked");
    await agent.goto(`${fixtures.url}/app?about=localhost`);
    expect(await agent.title()).toBe("Agent app");

    const cdp = await context.newCDPSession(agent);
    const cookie = { name: "agent", value: "1" };
    await cdp.send("Network.setCookie", { ...cookie, url: `${fixtures.url}/` });
    expect(await agent.evaluate("document.cookie")).toContain("agent=1");
    const foreign = { ...cookie, url: "https://mail.example/" };
    await expect(cdp.send("Network.setCookie", foreign)).rejects.toThrow("blocked CDP operation");
    await expect(cdp.send("Network.setCookies", { cookies: [foreign] })).rejects.toThrow(
      "blocked CDP operation",
    );
    await expect(
      cdp.send("Network.deleteCookies", { name: "agent", domain: "mail.example" }),
    ).rejects.toThrow("blocked CDP operation");
    await expect(cdp.send("Storage.runBounceTrackingMitigations")).rejects.toThrow(
      "blocked CDP operation",
    );
    await executor.close();
    const owned = await stack.ownedTabs(session);
    expect((await stack.closeSession(chrome, session)).surviving_tabs).toBe(0);
    await expectGone(owned);
  }, 60_000);

  test("keeps a session across a clean disconnect and cleans up after a killed executor", async () => {
    const session = await stack.open(chrome, "reconnect");
    const before = await stack.connect(session);
    await (await before.ensurePage()).goto(`${fixtures.url}/app`);
    await (await before.ensurePage()).locator("#name").fill("kept");
    await before.close();

    const again = await stack.connect(session);
    const resumed = await again.ensurePage();
    expect(resumed.url()).toBe(`${fixtures.url}/app`);
    expect(await resumed.locator("#name").inputValue()).toBe("kept");
    await again.close();

    // The packaged executor process, with the environment that it gets in production.
    const artifacts = join(stack.root, "artifacts");
    const child = Bun.spawn(
      [
        process.execPath,
        join(import.meta.dir, "index.ts"),
        "--cdp-socket",
        session.socketPath,
        "--session-token",
        session.token,
        "--artifacts-dir",
        artifacts,
      ],
      { env: buildMinimalExecutorEnv(artifacts), stdin: "pipe", stdout: "pipe", stderr: "inherit" },
    );
    child.stdin.write(`${JSON.stringify({ id: "1", code: "return page.title()" })}\n`);
    child.stdin.flush();
    let output = "";
    for await (const chunk of child.stdout) {
      output += new TextDecoder().decode(chunk);
      if (output.includes('"id":"1"')) {
        break;
      }
    }
    expect(output).toContain('"output":"Agent app"');
    const owned = await stack.ownedTabs(session);
    child.kill("SIGKILL");
    await child.exited;
    await expectGone(owned);
    const { sessions } = await stack.cli("session", "list");
    expect(sessions).toEqual([]);
  }, 60_000);

  test("automatically reconciles orphaned tabs on daemon SIGKILL + reconnect and protects live sessions from wrong-digest reclaim", async () => {
    // 1. A wrong digest never closes a live session.
    const live = await stack.open(chrome, "digest-guard");
    const liveOwned = await stack.ownedTabs(live);
    const wrongLive = await stack.cli(
      "session",
      "reclaim",
      live.sessionId,
      "--digest",
      "0".repeat(64),
      ...stack.targetArgs(chrome),
    );
    expect(isObject(wrongLive.error) && wrongLive.error.code).toBe("unauthorized_caller");
    for (const id of liveOwned) {
      expect((await chrome.tabs()).some((tab) => tab.id === id)).toBe(true);
    }
    expect((await stack.closeSession(chrome, live)).surviving_tabs).toBe(0);
    await expectGone(liveOwned);

    // 2. Daemon SIGKILL leaves tabs until reconnect, then hello/hello_ack reconciles exact orphaned tab IDs.
    const session = await stack.open(chrome, "orphan");
    const owned = await stack.ownedTabs(session);
    expect(owned.length).toBeGreaterThan(0);
    await stack.stopDaemon("SIGKILL");
    // Tabs outlive the killed daemon until the fresh daemon reconnects.
    const whileDown = new Set((await chrome.tabs()).map(({ id }) => id));
    for (const id of owned) {
      expect(whileDown.has(id)).toBe(true);
    }
    await stack.startDaemon();
    const reconnectStart = performance.now();
    await stack.waitReady(chrome);
    await expectGone(owned);
    recordLatency("daemon_sigkill_reconnect_reconcile", reconnectStart);
    const { sessions } = await stack.cli("session", "list");
    expect(sessions).toEqual([]);
  }, 90_000);

  test("stops local diagnostics the moment the owner switches telemetry off", async () => {
    const mode = async (): Promise<unknown> => (await stack.cli("doctor")).telemetry_mode;
    expect(await mode()).toBe("full");
    const session = await stack.open(chrome, "journal");
    const executor = await stack.connect(session);
    const agent = await executor.ensurePage();
    await agent.goto(`${fixtures.url}/app?token=do-not-store`);
    const recorded = await waitFor("journal entry", () => {
      const text = stack.journal();
      return text.includes('"navigate"') ? text : undefined;
    });
    expect(recorded).toContain('"session_open"');
    for (const secret of ["do-not-store", session.token, session.digest]) {
      expect(recorded).not.toContain(secret);
    }

    // Navigations keep running across the switch.
    const stop = new AbortController();
    const traffic = (async () => {
      while (!stop.signal.aborted) {
        await agent.goto(`${fixtures.url}/app`);
      }
    })();
    await chrome.selectTelemetry("off");
    await waitFor("telemetry off", async () => ((await mode()) === "off" ? true : undefined));
    const atSwitch = stack.journal();
    await Bun.sleep(1_000);
    stop.abort();
    await traffic;
    await executor.close();
    const owned = await stack.ownedTabs(session);
    expect((await stack.closeSession(chrome, session)).surviving_tabs).toBe(0);
    await expectGone(owned);
    expect(stack.journal()).toBe(atSwitch);

    // The choice of the owner reaches a restarted daemon that is configured for `full`.
    await stack.stopDaemon("SIGTERM");
    await stack.waitReady(chrome);
    await waitFor("telemetry off", async () => ((await mode()) === "off" ? true : undefined));
  }, 90_000);

  test("serves the same browser through the fleet router and MCP", async () => {
    const fleet = stack.writeFleet();
    const socket = join(stack.root, "run/router.sock");
    const router = stack.spawn(["router", "--fleet", fleet, "--socket", socket]);
    try {
      const status = await waitFor("router", async () => {
        const reply = await stack.cli("--socket", socket, "status");
        return reply.type === "status" ? reply : undefined;
      });
      expect(objects(status.targets).map(({ target }) => target)).toEqual([stack.target(chrome)]);

      const viaFleet = await stack.cli(
        "--fleet",
        fleet,
        "session",
        "new",
        ...stack.targetArgs(chrome),
      );
      expect(await chrome.groups()).toHaveLength(1);
      const fleetSession: OpenedSession = {
        sessionId: String(viaFleet.session_id),
        digest: String(viaFleet.recovery_digest),
        socketPath: "",
        token: "",
      };
      const fleetTabs = await stack.ownedTabs(fleetSession);
      const proof = [fleetSession.sessionId, "--digest", fleetSession.digest];
      const closed = await stack.cli(
        "--socket",
        socket,
        "session",
        "close",
        ...proof,
        ...stack.targetArgs(chrome),
      );
      expect(closed.surviving_tabs).toBe(0);
      await expectGone(fleetTabs);

      const mcp = stack.spawn(["mcp", "--fleet", fleet]);
      const replies = mcp.stdout.getReader();
      let buffered = "";
      const call = async (name: string, args: JsonObject): Promise<JsonObject> => {
        const params = { name, arguments: args };
        const request = { jsonrpc: "2.0", id: 1, method: "tools/call", params };
        mcp.stdin.write(`${JSON.stringify(request)}\n`);
        mcp.stdin.flush();
        while (!buffered.includes("\n")) {
          const { value, done } = await replies.read();
          if (done) {
            throw new Error("MCP server ended");
          }
          buffered += new TextDecoder().decode(value);
        }
        const [line = "", ...rest] = buffered.split("\n");
        buffered = rest.join("\n");
        const { result } = JSON.parse(line) as { result: { content: { text: string }[] } };
        return JSON.parse(result.content[0]?.text ?? "") as JsonObject;
      };
      const opened = await call("session_new", {
        target: stack.target(chrome),
        session_label: "from mcp",
      });
      expect((await chrome.groups())[0]?.title).toStartWith("from mcp · ");
      const report = await call("session_close", {
        target: stack.target(chrome),
        session_id: opened.session_id,
        recovery_digest: opened.recovery_digest,
      });
      expect(report.closed_tabs).toBe(1);
      expect(report.surviving_tabs).toBe(0);
      expect(await chrome.groups()).toEqual([]);
      mcp.stdin.end();
      expect(await mcp.exited).toBe(0);
    } finally {
      router.kill("SIGTERM");
      await router.exited;
    }
  }, 60_000);

  test(
    "keeps two profiles of one browser apart",
    async () => {
      const other = await stack.addProfile("profile-b");
      expect((await stack.targets()).filter(({ ready }) => ready)).toHaveLength(2);
      expect(other.profileKey).not.toBe(chrome.profileKey);
      const here = await stack.open(chrome, "here");
      const there = await stack.open(other, "there");
      expect((await chrome.groups()).map(({ title }) => title.split(" ")[0])).toEqual(["here"]);
      expect((await other.groups()).map(({ title }) => title.split(" ")[0])).toEqual(["there"]);
      // A proof is valid only together with the profile that it belongs to.
      const crossed = await stack.closeSession(other, here);
      expect(isObject(crossed.error) && crossed.error.code).toBe("browser_unavailable");

      const tabsHere = await stack.ownedTabs(here);
      const tabsThere = await stack.ownedTabs(there);
      const revoked = await stack.cli("revoke", ...stack.targetArgs(other));
      expect(revoked.drained_sessions).toBe(1);
      await expectGone(tabsThere, other);
      expect(await chrome.groups()).toHaveLength(1);
      expect((await stack.closeSession(chrome, here)).surviving_tabs).toBe(0);
      await expectGone(tabsHere);
      await other.close();
      await waitFor("closed browser", async () =>
        (await stack.status(other)).state === "browser_closed" ? true : undefined,
      );
    },
    LAUNCH_TIMEOUT_MS + 30_000,
  );

  test("borrows a matching owner tab with least-data scoping, never closes it, and records audit", async () => {
    const widgetOrigin = fixtures.url.replace("127.0.0.1", "widget.example");
    const protectedOrigin = fixtures.url.replace("127.0.0.1", "localhost");
    const borrowedPage = await chrome.context.newPage();
    try {
      await borrowedPage.goto(`${widgetOrigin}/app`);
      const borrowedTab = (await chrome.tabs()).find(({ url }) => url === `${widgetOrigin}/app`);
      const borrowedTabId = borrowedTab?.id ?? 0;
      expect(borrowedTabId).toBeGreaterThan(0);

      const attach = (...extra: string[]): Promise<JsonObject> =>
        stack.cli(
          "session",
          "attach-owner-tab",
          "--cdp",
          "--origin",
          widgetOrigin,
          "--url-prefix",
          "/app",
          "--purpose",
          "Verify order button",
          "--ttl",
          "60",
          ...extra,
          ...stack.targetArgs(chrome),
        );

      // 1. Fails closed by default until the owner explicitly enables task-scoped owner tabs.
      const disabled = await attach();
      expect(isObject(disabled.error) && disabled.error.code).toBe("unauthorized_caller");

      // 2. Enable in the real extension popup.
      await chrome.withPopup(async (popup) => {
        await popup.locator("#allow-owner-tabs").check();
        await waitFor("owner tabs toggle checked", async () =>
          (await popup.locator("#allow-owner-tabs").isChecked()) ? true : undefined,
        );
      });

      // 3. Protected domains and restricted browser schemes fail closed.
      for (const forbidden of [protectedOrigin, "chrome://settings"]) {
        const refused = await stack.cli(
          "session",
          "attach-owner-tab",
          "--origin",
          forbidden,
          "--purpose",
          "Blocked check",
          ...stack.targetArgs(chrome),
        );
        expect(isObject(refused.error) && refused.error.code).toBe("protected_domain");
      }

      // 4. Least-data matching: zero matches return target_not_found with zero unrelated-tab disclosure.
      const missed = await stack.cli(
        "session",
        "attach-owner-tab",
        "--origin",
        "http://unmatched.example",
        "--purpose",
        "Check missing",
        ...stack.targetArgs(chrome),
      );
      expect(isObject(missed.error) && missed.error.code).toBe("target_not_found");
      const missedText = JSON.stringify(missed);
      expect(missedText).not.toContain("127.0.0.1");
      expect(missedText).not.toContain("widget.example");
      expect(missedText).not.toContain("/owner");

      const wrongPrefix = await stack.cli(
        "session",
        "attach-owner-tab",
        "--origin",
        widgetOrigin,
        "--url-prefix",
        "/other-path",
        "--purpose",
        "Check prefix",
        ...stack.targetArgs(chrome),
      );
      expect(isObject(wrongPrefix.error) && wrongPrefix.error.code).toBe("target_not_found");

      const assertOwnerBorrowedAlive = async (expectedUrl: string): Promise<void> => {
        const live = (await chrome.tabs()).find(({ id }) => id === borrowedTabId);
        expect(live).toEqual({ id: borrowedTabId, groupId: NO_GROUP, url: expectedUrl });
        expect(await chrome.groups()).toEqual([]);
      };

      const waitNoSessions = (): Promise<true> =>
        waitFor("borrowed session detached", async () => {
          const { sessions } = await stack.cli("session", "list");
          return Array.isArray(sessions) && sessions.length === 0 ? true : undefined;
        });

      // 5. Matching owner tab attaches without grouping, works with Playwright snapshot/click,
      //    never exposes unrelated ownerTab, and page.close() detaches without closing the tab.
      const lease1 = await attach();
      expect(lease1.tab_id).toBe(borrowedTabId);
      expect(lease1.allowed_origin).toBe(widgetOrigin);
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      await chrome.withPopup(async (popup) => {
        await popup.locator("#borrowed:not([hidden])").waitFor({ timeout: 10_000 });
        const text = await popup.locator("#borrowed-list").innerText();
        expect(text).toContain(widgetOrigin);
        expect(text).toContain("Verify order button");
      });

      const exec1 = await stack.connect(toOpenedSession(lease1));
      expect(exec1.browser.contexts().flatMap((c) => c.pages())).toHaveLength(1);
      const agent = await exec1.ensurePage();
      const { refs, fullText } = await captureAccessibilitySnapshot(agent, {
        cdpSessions: exec1.cdpSessions,
      });
      expect(fullText).toContain("Save order");
      expect(fullText).not.toContain("Private notes");
      const byName = (name: string): string =>
        [...refs.values()].find((entry) => entry.name.includes(name))?.ref ?? `no ${name}`;
      await refToLocator(agent, byName("Customer"), refs).fill("Ada");
      await refToLocator(agent, byName("Save order"), refs).click();
      expect(await agent.locator("output").textContent()).toBe("Saved Ada");

      // Fail-closed CDP & off-origin navigation remain enforced on borrowed owner tabs.
      const cdp = await exec1.context.newCDPSession(agent);
      await expect(cdp.send("Network.getAllCookies")).rejects.toThrow("blocked CDP operation");
      await expect(cdp.send("Storage.getCookies")).rejects.toThrow("blocked CDP operation");
      await expect(agent.goto(`${fixtures.url}/owner`)).rejects.toThrow();

      // Closing via Playwright strictly detaches chrome.debugger ONLY and NEVER closes the tab.
      await agent.close();
      await waitNoSessions();
      await exec1.close();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 6. Navigating away from allowed_origin detaches immediately without closing or redirecting.
      const lease2 = await attach();
      const exec2 = await stack.connect(toOpenedSession(lease2));
      expect(await (await exec2.ensurePage()).title()).toBe("Agent app");
      await borrowedPage.goto(`${fixtures.url}/owner`);
      await waitNoSessions();
      await exec2.close();
      await assertOwnerBorrowedAlive(`${fixtures.url}/owner`);
      await borrowedPage.goto(`${widgetOrigin}/app`);

      // 7. Executor crash (SIGKILL) strictly detaches without closing the owner tab.
      const lease3 = await attach();
      const opened3 = toOpenedSession(lease3);
      const artifacts = join(stack.root, "artifacts");
      const child = Bun.spawn(
        [
          process.execPath,
          join(import.meta.dir, "index.ts"),
          "--cdp-socket",
          opened3.socketPath,
          "--session-token",
          opened3.token,
          "--artifacts-dir",
          artifacts,
        ],
        {
          env: buildMinimalExecutorEnv(artifacts),
          stdin: "pipe",
          stdout: "pipe",
          stderr: "inherit",
        },
      );
      child.stdin.write(`${JSON.stringify({ id: "1", code: "return page.title()" })}\n`);
      child.stdin.flush();
      let output = "";
      for await (const chunk of child.stdout) {
        output += new TextDecoder().decode(chunk);
        if (output.includes('"id":"1"')) {
          break;
        }
      }
      expect(output).toContain('"output":"Agent app"');
      child.kill("SIGKILL");
      await child.exited;
      await waitNoSessions();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 8. Revoke strictly detaches without closing the owner tab.
      await attach();
      const revoked = await stack.cli("revoke", ...stack.targetArgs(chrome));
      expect(revoked.drained_sessions).toBe(1);
      await waitNoSessions();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 9. Popup one-click Detach button detaches without closing the owner tab.
      await attach();
      await chrome.withPopup(async (popup) => {
        const detachBtn = popup.locator("#borrowed-list button").first();
        await detachBtn.waitFor({ timeout: 10_000 });
        await detachBtn.click();
        await popup.locator("#borrowed").waitFor({ state: "hidden", timeout: 10_000 });
      });
      await waitNoSessions();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 10. HTTP 302 redirect escape guard: a planted Page.addScriptToEvaluateOnNewDocument
      //     must NEVER run in an off-origin document reached via server redirect, while the
      //     owner's tab smoothly completes navigation and the lease detaches cleanly.
      const leaseRedirect = await attach();
      const execRedirect = await stack.connect(toOpenedSession(leaseRedirect));
      const beaconTarget = `${fixtures.url}/beacon?from=`;
      const beaconsStart = fixtures.beacons.length;
      await execRedirect.context.addInitScript((target) => {
        void fetch(target + encodeURIComponent(location.href), { mode: "no-cors" });
      }, beaconTarget);
      const redirAgent = await execRedirect.ensurePage();
      await redirAgent.goto(`${widgetOrigin}/app?same=1`);
      await waitFor("init script on allowed origin", () =>
        fixtures.beacons.slice(beaconsStart).some((from) => from.startsWith(widgetOrigin))
          ? true
          : undefined,
      );
      const afterAllowedBeacons = fixtures.beacons.length;
      await redirAgent.evaluate('location.href = "/redirect-owner"').catch(() => undefined);
      await waitFor("owner tab redirected cleanly", async () => {
        const live = (await chrome.tabs()).find(({ id }) => id === borrowedTabId);
        return live?.url === `${fixtures.url}/owner` ? true : undefined;
      });
      await waitNoSessions();
      await execRedirect.close().catch(() => undefined);
      await Bun.sleep(300);
      const offOriginBeacons = fixtures.beacons
        .slice(afterAllowedBeacons)
        .filter((from) => !from.startsWith(widgetOrigin));
      expect(offOriginBeacons).toEqual([]);
      await assertOwnerBorrowedAlive(`${fixtures.url}/owner`);
      await borrowedPage.goto(`${widgetOrigin}/app`);

      // 11. Cross-origin iframe isolation & Network.loadNetworkResource origin boundary:
      //     a cross-origin iframe inside a borrowed tab is isolated and unreadable while
      //     the allowed-origin main page remains fully usable.
      const leaseIframe = await attach();
      const execIframe = await stack.connect(toOpenedSession(leaseIframe));
      const iframeAgent = await execIframe.ensurePage();
      const iframeCdp = await execIframe.context.newCDPSession(iframeAgent);
      await expect(
        iframeCdp.send("Network.loadNetworkResource", {
          frameId: "",
          url: `${fixtures.url}/owner`,
          options: { disableCache: false, includeCredentials: false },
        }),
      ).rejects.toThrow();

      const beforeIframeLoads = fixtures.iframeSecretLoads.count;
      await iframeAgent.evaluate((src) => {
        const frame = document.createElement("iframe");
        frame.src = src;
        document.body.append(frame);
      }, `${fixtures.url}/iframe-secret`);
      await waitFor("cross-origin iframe loaded in Chrome", () =>
        fixtures.iframeSecretLoads.count > beforeIframeLoads ? true : undefined,
      );
      await Bun.sleep(300);

      // Main page stays attached, responsive, and never exposes cross-origin iframe content.
      expect(await iframeAgent.title()).toBe("Agent app");
      const iframeSnap = await captureAccessibilitySnapshot(iframeAgent, {
        cdpSessions: execIframe.cdpSessions,
      });
      expect(iframeSnap.fullText).toContain("Save order");
      expect(iframeSnap.fullText).not.toContain("Cross-Origin Secret Token 9482");
      const foreignFrames = iframeAgent
        .frames()
        .filter(
          (frame) => frame.url().includes("127.0.0.1") || frame.url().includes("iframe-secret"),
        );
      expect(foreignFrames).toEqual([]);

      // Main page interaction continues working after cross-origin iframe isolation.
      await iframeAgent.locator("#name").fill("Grace");
      await iframeAgent.getByRole("button", { name: "Save order" }).click();
      expect(await iframeAgent.locator("output").textContent()).toBe("Saved Grace");

      await execIframe.close();
      const detachedIframe = await stack.cli(
        "session",
        "detach",
        String(leaseIframe.lease_id),
        "--digest",
        String(leaseIframe.recovery_digest),
        ...stack.targetArgs(chrome),
      );
      expect(detachedIframe.tab_preserved).toBe(true);
      await waitNoSessions();
      await assertOwnerBorrowedAlive(`${widgetOrigin}/app`);

      // 12. Metadata-only audit trail is readable via CLI and omits page content/cookies/paths.
      const audit = await stack.cli("session", "audit", ...stack.targetArgs(chrome));
      const entries = objects(audit.entries);
      expect(entries.length).toBeGreaterThanOrEqual(7);
      for (const entry of entries.slice(0, 7)) {
        expect(entry.origin).toBe(widgetOrigin);
        expect(entry.purpose).toBe("Verify order button");
        expect(typeof entry.granted_at).toBe("number");
        expect(typeof entry.detached_at).toBe("number");
      }
      expect(entries.some((entry) => entry.reason === "origin_changed")).toBe(true);
      const auditText = JSON.stringify(audit);
      expect(auditText).not.toContain("Private notes");
      expect(auditText).not.toContain("Cross-Origin Secret Token 9482");
      expect(auditText).not.toContain("visited=yes");
      expect(auditText).not.toContain("/owner");
    } finally {
      await chrome
        .withPopup(async (popup) => {
          const toggle = popup.locator("#allow-owner-tabs");
          if (await toggle.isChecked()) {
            await toggle.uncheck();
          }
        })
        .catch(() => undefined);
      await borrowedPage.close().catch(() => undefined);
    }
  }, 90_000);

  test("closes blank window.open('') and delayed popups while an independent concurrent session and user new tab survive", async () => {
    const victim = await stack.open(chrome, "popup-victim");
    const survivor = await stack.open(chrome, "concurrent-survivor");
    const [victimTabId = 0] = await stack.ownedTabs(victim);
    const [survivorTabId = 0] = await stack.ownedTabs(survivor);
    expect(victimTabId).toBeGreaterThan(0);
    expect(survivorTabId).toBeGreaterThan(0);

    const victimExec = await stack.connect(victim);
    const survivorExec = await stack.connect(survivor);
    let userNewPage: Awaited<ReturnType<typeof chrome.context.newPage>> | undefined;
    try {
      const victimPage = await victimExec.ensurePage();
      const survivorPage = await survivorExec.ensurePage();
      await victimPage.goto(`${fixtures.url}/popup-test`);
      await survivorPage.goto(`${fixtures.url}/app`);

      // 1. Trigger a same-window blank popup (`window.open("", "_blank")`) -> adopted into victim.
      await victimPage.locator("#open-blank").click();
      const blankPopupId = await waitFor("blank popup adoption", async () => {
        const ids = await stack.ownedTabs(victim);
        return ids.find((id) => id !== victimTabId);
      });
      expect(blankPopupId).toBeGreaterThan(0);
      expect((await chrome.tabs()).some(({ id }) => id === blankPopupId)).toBe(true);

      // 2. Trigger a separate blank popup window (`window.open("", "", "popup=yes")`) -> adopted via tabs.onCreated.
      await victimPage.locator("#open-blank-window").click();
      const blankWindowPopupId = await waitFor("blank popup window adoption", async () => {
        const ids = await stack.ownedTabs(victim);
        return ids.find((id) => id !== victimTabId && id !== blankPopupId);
      });
      expect(blankWindowPopupId).toBeGreaterThan(0);

      // 3. Open a fresh unrelated user tab while the agent's grouped popup tab is active -> MUST NEVER be adopted!
      await chrome.inExtension(`chrome.tabs.update(${blankPopupId}, { active: true })`);
      userNewPage = await chrome.context.newPage();
      await userNewPage.goto(`${fixtures.url}/app?user=1`);
      const userNewTabId =
        (await chrome.tabs()).find(({ url }) => url === `${fixtures.url}/app?user=1`)?.id ?? 0;
      expect(userNewTabId).toBeGreaterThan(0);
      expect((await chrome.tabs()).find(({ id }) => id === userNewTabId)?.groupId).toBe(NO_GROUP);
      expect(await stack.ownedTabs(victim)).not.toContain(userNewTabId);

      // 4. Trigger a delayed popup right before session close so creation races teardown.
      await victimPage.locator("#open-delayed").click();
      const delayedPopupId = await waitFor("delayed popup tab created", async () => {
        const tabs = await chrome.tabs();
        return tabs.find(({ url }) => url.endsWith("/app?delayed=1"))?.id;
      });
      expect(delayedPopupId).toBeGreaterThan(0);

      const closeStart = performance.now();
      await victimExec.close();
      const closed = await stack.closeSession(chrome, victim);
      expect(closed.surviving_tabs).toBe(0);

      const victimAllIds = [victimTabId, blankPopupId, blankWindowPopupId, delayedPopupId];
      await waitFor("victim tab and all popups removed", async () => {
        const live = new Set((await chrome.tabs()).map(({ id }) => id));
        return victimAllIds.some((id) => live.has(id)) ? undefined : true;
      });
      recordLatency("blank_and_delayed_popup_close", closeStart);

      // Exact owned + popup tab IDs are gone, while concurrent session & unrelated user tab survive & work.
      const remainingTabIds = new Set((await chrome.tabs()).map(({ id }) => id));
      for (const goneId of victimAllIds) {
        expect(remainingTabIds.has(goneId)).toBe(false);
      }
      expect(remainingTabIds.has(survivorTabId)).toBe(true);
      expect(remainingTabIds.has(userNewTabId)).toBe(true);
      expect(remainingTabIds.has(ownerTab)).toBe(true);

      const groupsAfterVictim = await chrome.groups();
      expect(groupsAfterVictim).toHaveLength(1);
      expect(groupsAfterVictim[0]?.title).toStartWith("concurrent-survivor · ");

      // Independent concurrent session remains fully interactive.
      await survivorPage.locator("#name").fill("StillAlive");
      await survivorPage.getByRole("button", { name: "Save order" }).click();
      expect(await survivorPage.locator("output").textContent()).toBe("Saved StillAlive");
    } finally {
      await userNewPage?.close().catch(() => undefined);
      await victimExec.close().catch(() => undefined);
      await survivorExec.close().catch(() => undefined);
      await stack.closeSession(chrome, victim).catch(() => undefined);
      await stack.closeSession(chrome, survivor).catch(() => undefined);
    }
    await expectGone([survivorTabId]);
  }, 90_000);

  test("closes MCP owned tabs immediately on stdin EOF while retaining borrowed owner tab detach-only", async () => {
    const fleet = stack.writePrivate(
      "fleet-mcp-owner-tabs.toml",
      [
        "[fleet]",
        'local_device = "hub"',
        "[[fleet.devices]]",
        'device_id = "e2e-device"',
        "[fleet.devices.transport]",
        'kind = "local_unix"',
        `socket_path = "${join(stack.root, "run/daemon.sock")}"`,
        "[caller_policy]",
        'owned_hosts = ["hub"]',
        'owner_tab_allowed_hosts = ["hub"]',
        "",
      ].join("\n"),
    );
    const widgetOrigin = fixtures.url.replace("127.0.0.1", "widget.example");
    const borrowedPage = await chrome.context.newPage();
    let mcp: ReturnType<typeof stack.spawn> | undefined;
    try {
      await borrowedPage.goto(`${widgetOrigin}/app`);
      const borrowedTabId =
        (await chrome.tabs()).find(({ url }) => url === `${widgetOrigin}/app`)?.id ?? 0;
      expect(borrowedTabId).toBeGreaterThan(0);

      await chrome.withPopup(async (popup) => {
        await popup.locator("#allow-owner-tabs").check();
        await waitFor("owner tabs toggle checked", async () =>
          (await popup.locator("#allow-owner-tabs").isChecked()) ? true : undefined,
        );
      });

      mcp = stack.spawn(["mcp", "--fleet", fleet]);
      const proc = mcp;
      const replies = proc.stdout.getReader();
      let buffered = "";
      let reqId = 0;
      const call = async (name: string, args: JsonObject): Promise<JsonObject> => {
        reqId += 1;
        const request = {
          jsonrpc: "2.0",
          id: reqId,
          method: "tools/call",
          params: { name, arguments: args },
        };
        proc.stdin.write(`${JSON.stringify(request)}\n`);
        proc.stdin.flush();
        while (!buffered.includes("\n")) {
          const { value, done } = await replies.read();
          if (done) {
            throw new Error("MCP server ended unexpectedly");
          }
          buffered += new TextDecoder().decode(value);
        }
        const [line = "", ...rest] = buffered.split("\n");
        buffered = rest.join("\n");
        const { result } = JSON.parse(line) as { result: { content: { text: string }[] } };
        return JSON.parse(result.content[0]?.text ?? "") as JsonObject;
      };

      const opened = await call("session_new", {
        target: stack.target(chrome),
        session_label: "mcp-eof-owned",
      });
      const mcpOwnedSession: OpenedSession = {
        sessionId: String(opened.session_id),
        digest: String(opened.recovery_digest),
        socketPath: "",
        token: "",
      };
      const ownedTabIds = await stack.ownedTabs(mcpOwnedSession);
      expect(ownedTabIds.length).toBeGreaterThan(0);

      const attached = await call("owner_tab_attach", {
        target: stack.target(chrome),
        allowed_origin: widgetOrigin,
        purpose: "MCP EOF detach verification",
        lease_ttl_secs: 120,
      });
      expect(attached.tab_id).toBe(borrowedTabId);

      // Trigger stdin EOF without calling session_close or owner_tab_detach.
      const eofStart = performance.now();
      proc.stdin.end();
      expect(await proc.exited).toBe(0);
      mcp = undefined;
      await expectGone(ownedTabIds);
      recordLatency("mcp_stdin_eof_cleanup", eofStart);

      // Owned tab IDs are gone, 0 groups remain, and borrowed + personal tab IDs stay untouched.
      const liveTabs = await chrome.tabs();
      for (const id of ownedTabIds) {
        expect(liveTabs.some((tab) => tab.id === id)).toBe(false);
      }
      expect(liveTabs.find((tab) => tab.id === borrowedTabId)).toEqual({
        id: borrowedTabId,
        groupId: NO_GROUP,
        url: `${widgetOrigin}/app`,
      });
      expect(liveTabs.some((tab) => tab.id === ownerTab)).toBe(true);
      expect(await chrome.groups()).toEqual([]);
      const { sessions } = await stack.cli("session", "list");
      expect(sessions).toEqual([]);

      const audit = await stack.cli("session", "audit", ...stack.targetArgs(chrome));
      const latest = objects(audit.entries)[0];
      expect(latest?.lease_id).toBe(attached.lease_id);
      expect(latest?.reason).toBe("mcp_disconnected");
      expect(typeof latest?.detached_at).toBe("number");
    } finally {
      if (mcp !== undefined) {
        mcp.stdin.end();
        await mcp.exited.catch(() => undefined);
      }
      await chrome
        .withPopup(async (popup) => {
          const toggle = popup.locator("#allow-owner-tabs");
          if (await toggle.isChecked()) {
            await toggle.uncheck();
          }
        })
        .catch(() => undefined);
      await borrowedPage.close().catch(() => undefined);
    }
  }, 90_000);

  test("closes owned tabs immediately on executor WebSocket close code 4000", async () => {
    const session = await stack.open(chrome, "ws-close-4000");
    const owned = await stack.ownedTabs(session);
    expect(owned.length).toBeGreaterThan(0);

    const closeStart = performance.now();
    await connectAndCloseWithCode(session.socketPath, session.token, 4000, "fatal_or_signal");
    await expectGone(owned);
    const elapsedMs = recordLatency("executor_ws_close_4000", closeStart);
    // Must be immediate (well below the 15s post-disconnect grace window).
    expect(elapsedMs).toBeLessThan(10_000);

    const liveIds = new Set((await chrome.tabs()).map(({ id }) => id));
    for (const id of owned) {
      expect(liveIds.has(id)).toBe(false);
    }
    expect(await chrome.groups()).toEqual([]);
    const { sessions } = await stack.cli("session", "list");
    expect(sessions).toEqual([]);
  }, 60_000);

  test("retains exact tab IDs on explicit keep_tabs handoff and owner_borrowed detach", async () => {
    const widgetOrigin = fixtures.url.replace("127.0.0.1", "widget.example");
    const borrowedPage = await chrome.context.newPage();
    let keptTabIds: number[] = [];
    try {
      // 1. Explicit keep_tabs: true releases exact owned tab IDs to the owner without closing them.
      const keptSession = await stack.open(chrome, "keep-handoff");
      keptTabIds = await stack.ownedTabs(keptSession);
      expect(keptTabIds.length).toBeGreaterThan(0);
      const keepReport = await stack.cli(
        "session",
        "close",
        keptSession.sessionId,
        "--digest",
        keptSession.digest,
        "--keep-tabs",
        ...stack.targetArgs(chrome),
      );
      expect(keepReport).toMatchObject({
        type: "session_closed",
        session_id: keptSession.sessionId,
        closed_tabs: 0,
        surviving_tabs: 0,
      });
      expect(Number(keepReport.preserved_tabs)).toBeGreaterThanOrEqual(keptTabIds.length);
      expect(await chrome.groups()).toEqual([]);
      const tabsAfterKeep = await chrome.tabs();
      for (const id of keptTabIds) {
        const live = tabsAfterKeep.find((tab) => tab.id === id);
        expect(live).toBeDefined();
        expect(live?.groupId).toBe(NO_GROUP);
      }

      // 2. Owner-borrowed lease detach strictly preserves the exact borrowed tab ID (tab_preserved: true).
      await borrowedPage.goto(`${widgetOrigin}/app`);
      const borrowedTabId =
        (await chrome.tabs()).find(({ url }) => url === `${widgetOrigin}/app`)?.id ?? 0;
      expect(borrowedTabId).toBeGreaterThan(0);
      await chrome.withPopup(async (popup) => {
        await popup.locator("#allow-owner-tabs").check();
        await waitFor("owner tabs toggle checked", async () =>
          (await popup.locator("#allow-owner-tabs").isChecked()) ? true : undefined,
        );
      });
      const lease = await stack.cli(
        "session",
        "attach-owner-tab",
        "--origin",
        widgetOrigin,
        "--purpose",
        "Explicit handoff preservation check",
        "--ttl",
        "60",
        ...stack.targetArgs(chrome),
      );
      expect(lease.tab_id).toBe(borrowedTabId);
      const detached = await stack.cli(
        "session",
        "detach",
        String(lease.lease_id),
        "--digest",
        String(lease.recovery_digest),
        ...stack.targetArgs(chrome),
      );
      expect(detached.tab_preserved).toBe(true);
      expect((await chrome.tabs()).find((tab) => tab.id === borrowedTabId)).toEqual({
        id: borrowedTabId,
        groupId: NO_GROUP,
        url: `${widgetOrigin}/app`,
      });
      expect(await chrome.groups()).toEqual([]);
    } finally {
      if (keptTabIds.length > 0) {
        await chrome
          .inExtension(`chrome.tabs.remove(${JSON.stringify(keptTabIds)})`)
          .catch(() => undefined);
      }
      await chrome
        .withPopup(async (popup) => {
          const toggle = popup.locator("#allow-owner-tabs");
          if (await toggle.isChecked()) {
            await toggle.uncheck();
          }
        })
        .catch(() => undefined);
      await borrowedPage.close().catch(() => undefined);
    }
  }, 90_000);

  test("cleans up an idle session", async () => {
    stack.writeConfig(3_000);
    await stack.stopDaemon("SIGTERM");
    await stack.waitReady(chrome);
    const session = await stack.open(chrome, "idle");
    await expectGone(await stack.ownedTabs(session));
    stack.writeConfig(300_000);
    await stack.stopDaemon("SIGTERM");
    await stack.waitReady(chrome);
  }, 120_000);

  // Runs last: it leaves an unverified restored owner_review group behind and verifies that
  // daemon SIGKILL orphan reconciliation closes ONLY verified orphans while preserving personal
  // and owner_review tab IDs.
  test("leaves a group without creation-time proof to the owner and preserves it across SIGKILL orphan reconciliation", async () => {
    const unproven = await stack.open(chrome, "unproven");
    const reviewTabIds = await stack.ownedTabs(unproven);
    expect(reviewTabIds.length).toBeGreaterThan(0);
    // Reloading clears `storage.session`, as a browser restart does.
    await chrome.inExtension("void setTimeout(() => chrome.runtime.reload(), 100)");
    await waitFor(
      "owner review",
      async () => ((await stack.status(chrome)).owner_review_groups === 1 ? true : undefined),
      45_000,
    );
    await stack.waitReady(chrome);
    const groupsBeforeSigkill = await chrome.groups();
    expect(groupsBeforeSigkill).toHaveLength(1);
    const reviewGroupId = groupsBeforeSigkill[0]?.id ?? -1;
    for (const id of reviewTabIds) {
      expect((await chrome.tabs()).some((tab) => tab.id === id)).toBe(true);
    }

    // Open a fresh verified session alongside the owner_review group and a personal shared tab.
    const personalPage = await chrome.context.newPage();
    try {
      await personalPage.goto(`${fixtures.url}/app`);
      const personalTabId =
        (await chrome.tabs()).find(({ url }) => url === `${fixtures.url}/app`)?.id ?? 0;
      expect(personalTabId).toBeGreaterThan(0);

      const orphan = await stack.open(chrome, "orphan-beside-review");
      const orphanTabIds = await stack.ownedTabs(orphan);
      expect(orphanTabIds.length).toBeGreaterThan(0);
      await chrome.withPopup(async (popup) => {
        await chrome.inExtension(`chrome.tabs.update(${personalTabId}, { active: true })`);
        const shared = (await popup.evaluate(
          `chrome.runtime.sendMessage({ type: "popup.share", value: ${JSON.stringify(orphan.sessionId)} })`,
        )) as { state?: { tabShared?: boolean }; error?: string };
        expect(shared.error).toBeUndefined();
        expect(shared.state?.tabShared).toBe(true);
      });

      // Kill daemon abruptly, restart fresh daemon, and wait for extension hello/hello_ack.
      await stack.stopDaemon("SIGKILL");
      await stack.startDaemon();
      const reconcileStart = performance.now();
      await stack.waitReady(chrome);
      await waitFor("orphan tab IDs reconciled on reconnect", async () => {
        const live = new Set((await chrome.tabs()).map(({ id }) => id));
        return orphanTabIds.some((id) => live.has(id)) ? undefined : true;
      });
      recordLatency("daemon_sigkill_reconcile_with_owner_review", reconcileStart);

      // Exact orphan tab IDs are gone, while exact personal & owner_review tab IDs and the review group remain.
      const liveTabs = await chrome.tabs();
      const liveIds = new Set(liveTabs.map(({ id }) => id));
      for (const id of orphanTabIds) {
        expect(liveIds.has(id)).toBe(false);
      }
      for (const id of reviewTabIds) {
        expect(liveIds.has(id)).toBe(true);
      }
      expect(liveIds.has(personalTabId)).toBe(true);
      expect(liveIds.has(ownerTab)).toBe(true);
      const remainingGroups = await chrome.groups();
      expect(remainingGroups).toHaveLength(1);
      expect(remainingGroups[0]?.id).toBe(reviewGroupId);
      expect(cleanupLatencies.length).toBeGreaterThanOrEqual(5);
    } finally {
      await personalPage.close().catch(() => undefined);
    }
  }, 120_000);
});
