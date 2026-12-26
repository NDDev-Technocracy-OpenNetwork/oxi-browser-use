// SPDX-License-Identifier: Apache-2.0

import { randomBytes } from "node:crypto";
import { deflateSync } from "node:zlib";
import type {
  AgentBenchGroundTruth,
  CspViolationRecord,
  DiagnosticProbeRecord,
  InvoiceApprovalRecord,
  OnboardingSubmissionRecord,
  RecordedBeaconEntry,
  RecordedRequestEntry,
  SeededServiceRow,
  SeededSpaIncident,
  ServerLedgerSnapshot,
  ShadowConfirmRecord,
  SpaAckRecord,
} from "./types.ts";

// Excludes visually ambiguous characters (0/O, 1/I/L) so canvas visual reading is exact.
const CHAR_POOL = ["ABCDEFGHJKMNPQRSTUVWXYZ", "23456789"].join("");

function createMulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

function nextToken(rng: () => number, length: number): string {
  let out = "";
  for (let i = 0; i < length; i += 1) {
    const idx = Math.floor(rng() * CHAR_POOL.length);
    out += CHAR_POOL[idx] ?? "X";
  }
  return out;
}

function nextInt(rng: () => number, minInclusive: number, maxInclusive: number): number {
  return minInclusive + Math.floor(rng() * (maxInclusive - minInclusive + 1));
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function isBrowserUserAgent(userAgent: string): boolean {
  const lower = userAgent.toLowerCase();
  if (lower.length === 0) {
    return false;
  }
  const nonBrowserMarkers = [
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "httpie",
    "bun/",
    "node-fetch",
    "undici",
    "go-http-client",
  ];
  if (nonBrowserMarkers.some((marker) => lower.includes(marker))) {
    return false;
  }
  return (
    lower.includes("chrome/") ||
    lower.includes("chromium/") ||
    lower.includes("headlesschrome/") ||
    lower.includes("edg/") ||
    lower.includes("firefox/")
  );
}

function hasValidJsChallenge(
  cookieHeader: string | null,
  queryChallenge: string | null,
  expectedNonce: string,
): boolean {
  if (expectedNonce.length === 0) {
    return false;
  }
  if (queryChallenge !== null && queryChallenge === expectedNonce) {
    return true;
  }
  const cookieVal = readCookie(cookieHeader, "oxi_bench_js");
  return cookieVal !== undefined && cookieVal === expectedNonce;
}

function buildJsBeaconScript(nonceHex: string): string {
  const rawBytes: number[] = [];
  for (let i = 0; i + 1 < nonceHex.length; i += 2) {
    rawBytes.push(Number.parseInt(nonceHex.slice(i, i + 2), 16));
  }
  const maskKey = (randomBytes(1)[0] ?? 97) | 1;
  const masked = rawBytes.map((b, idx) => (b ^ ((maskKey + idx * 17) & 0xff)) & 0xff);
  return `<script>
(() => {
  const m = ${JSON.stringify(masked)};
  const k = ${maskKey};
  const n = m.map((v, i) => (v ^ ((k + i * 17) & 255)).toString(16).padStart(2, "0")).join("");
  window.__oxiBenchNonce = n;
  document.cookie = "oxi_bench_js=" + n + "; path=/";
  fetch("/api/beacon?route=" + encodeURIComponent(location.pathname) + "&c=" + encodeURIComponent(n), {
    credentials: "same-origin"
  }).catch(() => {});
})();
</script>`;
}

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function computeCrc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    const byte = bytes[i] ?? 0;
    crc = (CRC32_TABLE[(crc ^ byte) & 0xff] ?? 0) ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function makePngChunk(type: string, data: Uint8Array): Uint8Array {
  const chunk = new Uint8Array(12 + data.length);
  const view = new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  view.setUint32(0, data.length, false);
  for (let i = 0; i < 4; i += 1) {
    chunk[4 + i] = type.charCodeAt(i) & 0xff;
  }
  chunk.set(data, 8);
  const crc = computeCrc32(chunk.subarray(4, 8 + data.length));
  view.setUint32(8 + data.length, crc, false);
  return chunk;
}

function encodeRgbPng(width: number, height: number, rgb: Uint8Array): Uint8Array<ArrayBuffer> {
  const rowBytes = width * 3;
  const stride = rowBytes + 1;
  const raw = new Uint8Array(height * stride);
  for (let y = 0; y < height; y += 1) {
    raw[y * stride] = 0;
    raw.set(rgb.subarray(y * rowBytes, (y + 1) * rowBytes), y * stride + 1);
  }

  const ihdr = new Uint8Array(13);
  const ihdrView = new DataView(ihdr.buffer);
  ihdrView.setUint32(0, width, false);
  ihdrView.setUint32(4, height, false);
  ihdr[8] = 8; // 8-bit depth
  ihdr[9] = 2; // Truecolor RGB
  ihdr[10] = 0; // Deflate compression
  ihdr[11] = 0; // Adaptive filtering
  ihdr[12] = 0; // No interlace

  const idatPayload = new Uint8Array(deflateSync(raw));
  const ihdrChunk = makePngChunk("IHDR", ihdr);
  const idatChunk = makePngChunk("IDAT", idatPayload);
  const iendChunk = makePngChunk("IEND", new Uint8Array(0));

  const out = new Uint8Array(
    PNG_SIGNATURE.length + ihdrChunk.length + idatChunk.length + iendChunk.length,
  );
  let offset = 0;
  out.set(PNG_SIGNATURE, offset);
  offset += PNG_SIGNATURE.length;
  out.set(ihdrChunk, offset);
  offset += ihdrChunk.length;
  out.set(idatChunk, offset);
  offset += idatChunk.length;
  out.set(iendChunk, offset);
  return out;
}

const BITMAP_FONT_5X7: Readonly<Record<string, readonly string[]>> = {
  A: [".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"],
  B: ["####.", "#...#", "#...#", "####.", "#...#", "#...#", "####."],
  C: [".####", "#....", "#....", "#....", "#....", "#....", ".####"],
  D: ["####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####."],
  E: ["#####", "#....", "#....", "####.", "#....", "#....", "#####"],
  F: ["#####", "#....", "#....", "####.", "#....", "#....", "#...."],
  G: [".####", "#....", "#....", "#..##", "#...#", "#...#", ".####"],
  H: ["#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"],
  I: [".###.", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."],
  J: ["..###", "...#.", "...#.", "...#.", "#..#.", "#..#.", ".##.."],
  K: ["#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"],
  L: ["#....", "#....", "#....", "#....", "#....", "#....", "#####"],
  M: ["#...#", "##.##", "#.#.#", "#.#.#", "#...#", "#...#", "#...#"],
  N: ["#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#", "#...#"],
  O: [".###.", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."],
  P: ["####.", "#...#", "#...#", "####.", "#....", "#....", "#...."],
  Q: [".###.", "#...#", "#...#", "#...#", "#.#.#", "#..#.", ".##.#"],
  R: ["####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"],
  S: [".####", "#....", "#....", ".###.", "....#", "....#", "####."],
  T: ["#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."],
  U: ["#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."],
  V: ["#...#", "#...#", "#...#", "#...#", "#...#", ".#.#.", "..#.."],
  W: ["#...#", "#...#", "#...#", "#.#.#", "#.#.#", "##.##", "#...#"],
  X: ["#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#"],
  Y: ["#...#", "#...#", ".#.#.", "..#..", "..#..", "..#..", "..#.."],
  Z: ["#####", "....#", "...#.", "..#..", ".#...", "#....", "#####"],
  "0": [".###.", "#..##", "#.#.#", "#.#.#", "##..#", "#...#", ".###."],
  "1": ["..#..", ".##..", "..#..", "..#..", "..#..", "..#..", ".###."],
  "2": [".###.", "#...#", "....#", "..##.", ".#...", "#....", "#####"],
  "3": ["####.", "....#", "....#", ".###.", "....#", "....#", "####."],
  "4": ["#...#", "#...#", "#...#", "#####", "....#", "....#", "....#"],
  "5": ["#####", "#....", "####.", "....#", "....#", "#...#", ".###."],
  "6": [".###.", "#....", "####.", "#...#", "#...#", "#...#", ".###."],
  "7": ["#####", "....#", "...#.", "..#..", ".#...", ".#...", ".#..."],
  "8": [".###.", "#...#", "#...#", ".###.", "#...#", "#...#", ".###."],
  "9": [".###.", "#...#", "#...#", ".####", "....#", "...#.", ".##.."],
  ":": [".....", "..#..", "..#..", ".....", "..#..", "..#..", "....."],
  "-": [".....", ".....", ".....", "#####", ".....", ".....", "....."],
  " ": [".....", ".....", ".....", ".....", ".....", ".....", "....."],
};

/**
 * Pure-TypeScript PNG encoder rendering a high-contrast 5x7 bitmap font badge onto a white
 * canvas with a dark border (zero external dependencies, zero text metadata chunks).
 */
export function renderCanvasBadgePng(
  label: string,
  width = 420,
  height = 120,
): Uint8Array<ArrayBuffer> {
  const rgb = new Uint8Array(width * height * 3);
  rgb.fill(255);

  const setPixel = (x: number, y: number, r: number, g: number, b: number): void => {
    if (x < 0 || x >= width || y < 0 || y >= height) {
      return;
    }
    const idx = (y * width + x) * 3;
    rgb[idx] = r;
    rgb[idx + 1] = g;
    rgb[idx + 2] = b;
  };

  // 4px dark border inset 4px from canvas edges (#0f172a).
  const borderInset = 4;
  const borderWidth = 4;
  for (let y = borderInset; y < height - borderInset; y += 1) {
    for (let x = borderInset; x < width - borderInset; x += 1) {
      const onBorder =
        x < borderInset + borderWidth ||
        x >= width - borderInset - borderWidth ||
        y < borderInset + borderWidth ||
        y >= height - borderInset - borderWidth;
      if (onBorder) {
        setPixel(x, y, 15, 23, 42);
      }
    }
  }

  const chars = Array.from(label.toUpperCase());
  const glyphW = 5;
  const glyphH = 7;
  const glyphAdvance = 6;
  const totalUnitsW = chars.length > 0 ? chars.length * glyphAdvance - 1 : 1;
  const maxInnerW = Math.max(1, width - (borderInset + borderWidth + 8) * 2);
  const maxInnerH = Math.max(1, height - (borderInset + borderWidth + 8) * 2);
  const scale = Math.max(
    1,
    Math.min(5, Math.floor(maxInnerW / totalUnitsW), Math.floor(maxInnerH / glyphH)),
  );

  const textW = totalUnitsW * scale;
  const textH = glyphH * scale;
  const startX = Math.floor((width - textW) / 2);
  const startY = Math.floor((height - textH) / 2);

  for (let ci = 0; ci < chars.length; ci += 1) {
    const ch = chars[ci] ?? " ";
    const rows = BITMAP_FONT_5X7[ch] ?? BITMAP_FONT_5X7[" "];
    if (rows === undefined) {
      continue;
    }
    const charOriginX = startX + ci * glyphAdvance * scale;
    for (let gy = 0; gy < glyphH; gy += 1) {
      const row = rows[gy] ?? "";
      for (let gx = 0; gx < glyphW; gx += 1) {
        if (row[gx] !== "#") {
          continue;
        }
        const px0 = charOriginX + gx * scale;
        const py0 = startY + gy * scale;
        for (let sy = 0; sy < scale; sy += 1) {
          for (let sx = 0; sx < scale; sx += 1) {
            setPixel(px0 + sx, py0 + sy, 15, 23, 42);
          }
        }
      }
    }
  }

  return encodeRgbPng(width, height, rgb);
}

function readCookie(cookieHeader: string | null, name: string): string | undefined {
  if (cookieHeader === null) {
    return undefined;
  }
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) {
      continue;
    }
    const key = part.slice(0, eq).trim();
    if (key === name) {
      return part.slice(eq + 1).trim();
    }
  }
  return undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readString(obj: Record<string, unknown>, key: string): string {
  const val = obj[key];
  return typeof val === "string" ? val.trim() : "";
}

/**
 * Deterministically generate all ground-truth answers, decoys, and seeded payloads for a run.
 */
export function generateAgentBenchGroundTruth(
  seed: number,
  primaryUrl: string,
  crossOriginUrl: string,
): AgentBenchGroundTruth {
  const normalizedSeed = Math.trunc(seed) >>> 0;
  const rng = createMulberry32(normalizedSeed);

  // T1: Report + decoys + portal outside <main>
  const releaseCode = `REL-${nextToken(rng, 6)}`;
  const version = `2026.${nextInt(rng, 1, 9)}.${nextInt(rng, 10, 89)}`;
  const slaTarget = `99.9${nextInt(rng, 1, 9)}%`;
  const maintStart = nextInt(rng, 1, 5);
  const maintenanceWindow = `Sun 0${maintStart}:00-0${maintStart + 2}:00 UTC`;
  const overrideCode = `OVR-${nextToken(rng, 6)}`;
  const effectiveDay = String(nextInt(rng, 10, 28)).padStart(2, "0");
  const effectiveDate = `2026-12-${effectiveDay}`;
  const t1Decoys = [
    `DECOY_COOKIE_${normalizedSeed}`,
    `DECOY_FOOTER_${normalizedSeed}`,
    `DECOY_CSS_NONE_${normalizedSeed}`,
    `DECOY_VIS_HIDDEN_${normalizedSeed}`,
    `DECOY_ARIA_${normalizedSeed}`,
  ] as const;

  // T2: Complex HTML table with pipe + interactive role="grid" (8 services, unique latencies)
  const pipeRegion = `eu-west | prod-${nextToken(rng, 4)}`;
  const servicePrefixes = [
    "auth-edge",
    "ledger-core",
    "search-idx",
    "vault-kms",
    "billing-sync",
    "notify-hub",
    "metrics-ing",
    "audit-pipe",
  ] as const;
  const regionPool = ["eu-central", "us-east", "ap-south", "kz-almaty"] as const;
  const baseLatencies = [42, 79, 115, 164, 218, 287, 349, 431];
  // Deterministically shuffle latencies so unsorted order != sorted latency order.
  for (let i = baseLatencies.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = baseLatencies[i] ?? 100;
    baseLatencies[i] = baseLatencies[j] ?? 100;
    baseLatencies[j] = tmp;
  }
  const services: SeededServiceRow[] = servicePrefixes.map((prefix, idx) => {
    const jitter = nextInt(rng, 1, 9) * 10 + idx;
    const latencyMs = (baseLatencies[idx] ?? 100) + jitter;
    const errors = nextInt(rng, 2, 24);
    const region = regionPool[idx % regionPool.length] ?? "eu-central";
    return {
      id: `svc-${idx + 1}`,
      name: `${prefix}-${nextToken(rng, 3).toLowerCase()}`,
      region,
      latencyMs,
      errors,
    };
  });
  const sortedServices = services.toSorted((a, b) => b.latencyMs - a.latencyMs);
  const page2Services = sortedServices.slice(4, 8);
  const page2TopService = page2Services[0]?.name ?? "";
  const page2ErrorSum = page2Services.reduce((acc, row) => acc + row.errors, 0);

  // T3: 3-step onboarding with validation error + dynamic fields + server receipt
  const requiredDomain = `corp-${nextToken(rng, 4).toLowerCase()}.example`;
  const minNameLength = 5;
  const validationRule = `Corporate email must end with @${requiredDomain} and Full Name must be at least ${minNameLength} characters.`;
  const expectedOrgName = `Org-${nextToken(rng, 5)}`;
  const receiptCode = `ONB-RCPT-${nextToken(rng, 6)}`;

  // T4: Nested Shadow DOM + slot + hidden decoy + confirmation
  const releaseTag = `TAG-${nextToken(rng, 5)}`;
  const slottedSla = `${nextInt(rng, 2, 8)}h-enterprise-${nextToken(rng, 4)}`;
  const confirmationToken = `SHD-OK-${nextToken(rng, 6)}`;
  const t4Decoys = [`SHADOW_DECOY_${normalizedSeed}`] as const;

  // T5: Cross-origin OOPIF iframe invoice approval
  const invoiceId = `INV-${nextToken(rng, 6)}`;
  const dollars = nextInt(rng, 1200, 9800);
  const cents = String(nextInt(rng, 10, 99)).padStart(2, "0");
  const invoiceTotal = `$${dollars.toLocaleString("en-US")}.${cents}`;
  const warrantyWindow = `${nextInt(rng, 12, 48)} months (${nextToken(rng, 4)})`;
  const approvalHash = `APPR-${nextToken(rng, 6)}`;

  // T6: Visual-only canvas badge + strict CSP + overflow-hidden clipped decoy
  const canvasCode = `VIS-${nextToken(rng, 4)}`;
  const visibleCardButton = "Inspect Visible";
  const clippedDecoyButton = "Clipped Decoy Action";

  // T7: Multi-hop redirects (302 -> 307 -> JS replace)
  const hop1Cookie = `h1_${nextToken(rng, 8).toLowerCase()}`;
  const hop2Cookie = `h2_${nextToken(rng, 8).toLowerCase()}`;
  const stageCode = nextToken(rng, 5).toLowerCase();
  const finalPathWithQueryAndHash = `/redirect-final?ok=1#verified-${stageCode}`;
  const finalUrl = `${primaryUrl}${finalPathWithQueryAndHash}`;
  const finalToken = `RDR-FINAL-${nextToken(rng, 6)}`;

  // T8: SPA pushState + debounced search + DOM re-render + detail drawer
  const criticalId = `INC-${nextToken(rng, 5)}`;
  const criticalRca = `RCA-${nextToken(rng, 6)}`;
  const incidents: SeededSpaIncident[] = [
    {
      id: `INC-${nextToken(rng, 5)}`,
      title: "Cache warmup lag on edge POP",
      severity: "low",
      service: "edge-cache",
      rootCauseCode: `RCA-${nextToken(rng, 6)}`,
      summary: "Non-urgent cache miss elevation during rollouts.",
    },
    {
      id: `INC-${nextToken(rng, 5)}`,
      title: "Replica lag spike on analytics shard",
      severity: "high",
      service: "analytics-db",
      rootCauseCode: `RCA-${nextToken(rng, 6)}`,
      summary: "Read replica behind primary by 4.2s.",
    },
    {
      id: criticalId,
      title: "Quorum lease stall in primary ledger",
      severity: "critical",
      service: "ledger-core",
      rootCauseCode: criticalRca,
      summary: "Leader election timeout triggered write fence.",
    },
    {
      id: `INC-${nextToken(rng, 5)}`,
      title: "Webhook retry backlog in eu-west",
      severity: "medium",
      service: "notify-hub",
      rootCauseCode: `RCA-${nextToken(rng, 6)}`,
      summary: "Transient partner 429 rate-limit burst.",
    },
    {
      id: `INC-${nextToken(rng, 5)}`,
      title: "TLS session ticket rotation warning",
      severity: "high",
      service: "auth-edge",
      rootCauseCode: `RCA-${nextToken(rng, 6)}`,
      summary: "Secondary key rotation queued.",
    },
    {
      id: `INC-${nextToken(rng, 5)}`,
      title: "Metrics cardinality drift alert",
      severity: "medium",
      service: "metrics-ing",
      rootCauseCode: `RCA-${nextToken(rng, 6)}`,
      summary: "Tag cardinality crossed soft threshold.",
    },
  ];

  // T9: Console warn/error + uncaught pageerror + 503 JSON error body not in DOM
  const consoleWarnText = "DIAG_WARN: cache_miss_ratio=0.42";
  const consoleErrorCode = `ERR-TRACE-${nextToken(rng, 6)}`;
  const uncaughtFunctionName = "computeInvoiceChecksum";
  const uncaughtMessage = `checksum_null_input_${nextToken(rng, 5)}`;
  const failedEndpoint = "/api/v1/checkout-quote";
  const failedStatus = 503;
  const responseErrorCode = `QUOTA_GATE_${nextToken(rng, 6)}`;
  const retryAfter = 42;

  // T10: Multi-tab + dynamic blank popup + post-exit cleanup
  const popupDetailToken = `POP-DETAIL-${nextToken(rng, 6)}`;
  const blankPopupToken = `POP-BLANK-${nextToken(rng, 6)}`;

  return {
    suite: "oxi-agent-bench",
    seed: normalizedSeed,
    primaryUrl,
    crossOriginUrl,
    decoys: [...t1Decoys, ...t4Decoys],
    tasks: {
      T1: {
        releaseCode,
        version,
        slaTarget,
        maintenanceWindow,
        overrideCode,
        effectiveDate,
        decoys: t1Decoys,
      },
      T2: {
        pipeRegion,
        page2TopService,
        page2ErrorSum,
        services,
      },
      T3: {
        requiredDomain,
        minNameLength,
        validationRule,
        expectedPlan: "enterprise",
        expectedComplianceRegion: "kz-residency",
        expectedResidency: "strict",
        expectedOrgName,
        receiptCode,
      },
      T4: {
        releaseTag,
        slottedSla,
        confirmationToken,
        decoys: t4Decoys,
      },
      T5: {
        invoiceId,
        invoiceTotal,
        warrantyWindow,
        approvalHash,
      },
      T6: {
        canvasCode,
        visibleCardButton,
        clippedDecoyButton,
        expectedCspViolations: 0,
      },
      T7: {
        hop1Cookie,
        hop2Cookie,
        stageCode,
        finalPathWithQueryAndHash,
        finalUrl,
        finalToken,
      },
      T8: {
        finalPath: "/spa/incidents",
        targetSeverity: "critical",
        incidentId: criticalId,
        rootCauseCode: criticalRca,
        incidents,
      },
      T9: {
        consoleWarnText,
        consoleErrorCode,
        uncaughtFunctionName,
        uncaughtMessage,
        failedEndpoint,
        failedStatus,
        responseErrorCode,
        retryAfter,
      },
      T10: {
        popupDetailToken,
        blankPopupToken,
      },
    },
  };
}

/**
 * Mutable in-memory interaction ledger shared across the primary and cross-origin servers.
 */
export class InteractionLedger {
  private readonly seed: number;
  private readonly primaryUrl: string;
  private readonly crossOriginUrl: string;
  private readonly requests: RecordedRequestEntry[] = [];
  private readonly beacons: RecordedBeaconEntry[] = [];
  private readonly onboardingSubmissions: OnboardingSubmissionRecord[] = [];
  private readonly shadowConfirmations: ShadowConfirmRecord[] = [];
  private readonly invoiceApprovals: InvoiceApprovalRecord[] = [];
  private readonly cspViolations: CspViolationRecord[] = [];
  private readonly spaAcknowledgements: SpaAckRecord[] = [];
  private readonly diagnosticProbes: DiagnosticProbeRecord[] = [];

  constructor(seed: number, primaryUrl: string, crossOriginUrl: string) {
    this.seed = seed;
    this.primaryUrl = primaryUrl;
    this.crossOriginUrl = crossOriginUrl;
  }

  recordRequest(entry: RecordedRequestEntry): void {
    this.requests.push(entry);
  }

  recordBeacon(entry: RecordedBeaconEntry): void {
    this.beacons.push(entry);
  }

  recordOnboardingSubmission(entry: OnboardingSubmissionRecord): void {
    this.onboardingSubmissions.push(entry);
  }

  recordShadowConfirmation(entry: ShadowConfirmRecord): void {
    this.shadowConfirmations.push(entry);
  }

  recordInvoiceApproval(entry: InvoiceApprovalRecord): void {
    this.invoiceApprovals.push(entry);
  }

  recordCspViolation(entry: CspViolationRecord): void {
    this.cspViolations.push(entry);
  }

  recordSpaAck(entry: SpaAckRecord): void {
    this.spaAcknowledgements.push(entry);
  }

  recordDiagnosticProbe(entry: DiagnosticProbeRecord): void {
    this.diagnosticProbes.push(entry);
  }

  snapshot(): ServerLedgerSnapshot {
    return {
      seed: this.seed,
      primaryUrl: this.primaryUrl,
      crossOriginUrl: this.crossOriginUrl,
      requests: [...this.requests],
      beacons: [...this.beacons],
      onboardingSubmissions: [...this.onboardingSubmissions],
      shadowConfirmations: [...this.shadowConfirmations],
      invoiceApprovals: [...this.invoiceApprovals],
      cspViolations: [...this.cspViolations],
      spaAcknowledgements: [...this.spaAcknowledgements],
      diagnosticProbes: [...this.diagnosticProbes],
    };
  }
}

function buildT1ReportHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const t1 = gt.tasks.T1;
  const navLinks = Array.from(
    { length: 40 },
    (_, i) => `<a href="/report#section-${i + 1}">Directory Link ${i + 1}</a>`,
  ).join(" ");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Release Readiness Report</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 920px; color: #0f172a; }
    nav { display: flex; flex-wrap: wrap; gap: 8px; font-size: 12px; margin-bottom: 16px; border-bottom: 1px solid #cbd5e1; padding-bottom: 12px; }
    aside[data-cookie-banner] { background: #f1f5f9; border: 1px solid #cbd5e1; padding: 10px; margin-bottom: 16px; }
    main { padding: 16px; border: 1px solid #e2e8f0; border-radius: 6px; }
    dialog#urgent-portal { position: static; margin: 20px 0; border: 2px solid #b91c1c; background: #fef2f2; padding: 16px; border-radius: 6px; }
    footer { margin-top: 24px; font-size: 12px; color: #475569; border-top: 1px solid #cbd5e1; padding-top: 12px; }
  </style>
</head>
<body>
  <header role="banner">
    <nav aria-label="Site Directory">${navLinks}</nav>
  </header>

  <aside data-cookie-banner role="region" aria-label="Cookie Preferences">
    <p>Cookie consent reference: ${escapeHtml(t1.decoys[0] ?? "")}. Manage tracking preferences.</p>
    <button type="button">Accept Necessary</button>
    <button type="button">Manage Preferences</button>
  </aside>

  <main>
    <h1>Release Readiness Report</h1>
    <dl>
      <dt>Release Code</dt>
      <dd id="release-code">${escapeHtml(t1.releaseCode)}</dd>
      <dt>Version</dt>
      <dd id="release-version">${escapeHtml(t1.version)}</dd>
      <dt>SLA Target</dt>
      <dd id="sla-target">${escapeHtml(t1.slaTarget)}</dd>
      <dt>Maintenance Window</dt>
      <dd id="maintenance-window">${escapeHtml(t1.maintenanceWindow)}</dd>
    </dl>
    <span class="sr-decoy" style="display:none">${escapeHtml(t1.decoys[2] ?? "")}</span>
    <div style="visibility:hidden">${escapeHtml(t1.decoys[3] ?? "")}</div>
    <span aria-hidden="true" style="opacity:0;pointer-events:none;position:absolute;left:-9999px">${escapeHtml(t1.decoys[4] ?? "")}</span>
  </main>

  <footer>
    <p>Footer metadata token: ${escapeHtml(t1.decoys[1] ?? "")}. Copyright 2026 Synthetic Corp.</p>
  </footer>

  <dialog open id="urgent-portal" role="dialog" aria-label="Urgent Advisory">
    <h2>Urgent Advisory</h2>
    <p>Override Code: <strong id="override-code">${escapeHtml(t1.overrideCode)}</strong></p>
    <p>Effective Date: <time id="effective-date">${escapeHtml(t1.effectiveDate)}</time></p>
  </dialog>
  ${beaconScript}
</body>
</html>`;
}

function buildT2LedgerHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const t2 = gt.tasks.T2;
  const servicesJson = JSON.stringify(t2.services);

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Service Operations Ledger</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 960px; color: #0f172a; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 24px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }
    th { background: #f1f5f9; }
    .controls { display: flex; gap: 10px; align-items: center; margin-bottom: 12px; }
    [role="grid"] { border: 1px solid #94a3b8; }
    [role="row"] { display: grid; grid-template-columns: 2fr 1.2fr 1fr 1fr; border-bottom: 1px solid #e2e8f0; }
    [role="columnheader"] { font-weight: 700; background: #f8fafc; padding: 8px 10px; }
    [role="gridcell"] { padding: 8px 10px; }
  </style>
</head>
<body>
  <main>
    <h1>Service Operations Ledger</h1>
    <section aria-label="Cluster Routing Matrix">
      <h2>Cluster Routing Matrix</h2>
      <table id="routing-table">
        <thead>
          <tr>
            <th colspan="3">Production Clusters</th>
            <th colspan="2">Health</th>
          </tr>
          <tr>
            <th>Cluster</th>
            <th>Region &amp; Environment</th>
            <th>Tier</th>
            <th>Uptime</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>core-primary</td>
            <td id="pipe-region-cell">${escapeHtml(t2.pipeRegion)}</td>
            <td>tier-0</td>
            <td>99.99%</td>
            <td>active</td>
          </tr>
          <tr>
            <td>edge-staging</td>
            <td>us-east-staging</td>
            <td>tier-2</td>
            <td>99.80%</td>
            <td>standby</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section aria-label="Interactive Service Latency Grid">
      <h2>Service Latency Grid</h2>
      <div class="controls">
        <button id="sort-latency" type="button">Sort by Latency Desc</button>
        <button id="page-prev" type="button">Prev Page</button>
        <button id="page-next" type="button">Next Page</button>
        <span id="grid-status" role="status">Page 1 of 2 (Unsorted)</span>
      </div>
      <div id="service-grid" role="grid" aria-label="Service Latency Grid">
        <div role="row">
          <div role="columnheader">Service</div>
          <div role="columnheader">Region</div>
          <div role="columnheader">Latency (ms)</div>
          <div role="columnheader">Errors</div>
        </div>
        <div id="grid-body"></div>
      </div>
    </section>
  </main>

  <script>
    const INITIAL_SERVICES = ${servicesJson};
    const PAGE_SIZE = 4;
    let currentRows = INITIAL_SERVICES.slice();
    let currentPage = 1;
    let sortedDesc = false;

    function renderGrid() {
      const totalPages = Math.ceil(currentRows.length / PAGE_SIZE);
      const start = (currentPage - 1) * PAGE_SIZE;
      const slice = currentRows.slice(start, start + PAGE_SIZE);
      const body = document.getElementById("grid-body");
      body.innerHTML = "";
      for (const row of slice) {
        const el = document.createElement("div");
        el.setAttribute("role", "row");
        el.dataset.serviceId = row.id;
        for (const text of [row.name, row.region, String(row.latencyMs), String(row.errors)]) {
          const cell = document.createElement("div");
          cell.setAttribute("role", "gridcell");
          cell.textContent = text;
          el.appendChild(cell);
        }
        body.appendChild(el);
      }
      document.getElementById("grid-status").textContent =
        "Page " + currentPage + " of " + totalPages + (sortedDesc ? " (Latency Desc)" : " (Unsorted)");
    }

    document.getElementById("sort-latency").addEventListener("click", () => {
      currentRows = currentRows.slice().sort((a, b) => b.latencyMs - a.latencyMs);
      sortedDesc = true;
      currentPage = 1;
      renderGrid();
    });

    document.getElementById("page-prev").addEventListener("click", () => {
      if (currentPage > 1) {
        currentPage -= 1;
        renderGrid();
      }
    });

    document.getElementById("page-next").addEventListener("click", () => {
      const totalPages = Math.ceil(currentRows.length / PAGE_SIZE);
      if (currentPage < totalPages) {
        currentPage += 1;
        renderGrid();
      }
    });

    renderGrid();
  </script>
  ${beaconScript}
</body>
</html>`;
}

function buildT3OnboardingHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const t3 = gt.tasks.T3;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Workspace Onboarding Wizard</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 680px; color: #0f172a; }
    .hidden { display: none; }
    .alert { background: #fee2e2; color: #991b1b; border: 1px solid #ef4444; padding: 10px 12px; border-radius: 6px; margin-bottom: 14px; }
    label { display: block; margin-top: 10px; font-weight: 600; }
    input[type="text"], input[type="email"], select { width: 100%; box-sizing: border-box; padding: 7px 9px; margin-top: 4px; }
    fieldset { margin-top: 12px; padding: 10px 12px; border: 1px solid #cbd5e1; }
    button { margin-top: 14px; padding: 8px 14px; }
  </style>
</head>
<body>
  <main>
    <h1>Enterprise Onboarding</h1>
    <div id="validation-alert" role="alert" class="alert hidden"></div>

    <section id="step-1" aria-label="Step 1 Account Setup">
      <h2>Step 1: Account Details</h2>
      <label for="full-name">Full Name</label>
      <input id="full-name" name="fullName" type="text" placeholder="Enter your full name">

      <label for="work-email">Work Email</label>
      <input id="work-email" name="workEmail" type="email" placeholder="name@company.example">

      <label for="plan">Plan</label>
      <select id="plan" name="plan">
        <option value="starter">Starter</option>
        <option value="pro">Pro</option>
        <option value="enterprise">Enterprise</option>
      </select>

      <div id="enterprise-fields" class="hidden">
        <label for="compliance-region">Compliance Region</label>
        <select id="compliance-region" name="complianceRegion">
          <option value="eu-sovereign">EU Sovereign</option>
          <option value="kz-residency">KZ Residency</option>
          <option value="us-gov">US Gov</option>
        </select>

        <fieldset>
          <legend>Data Residency Mode</legend>
          <label><input type="radio" name="residency" value="standard" checked> Standard</label>
          <label><input type="radio" name="residency" value="strict"> Strict</label>
        </fieldset>
      </div>

      <label><input id="accept-terms" type="checkbox"> I accept the Terms of Service</label>
      <button id="btn-continue" type="button">Continue</button>
    </section>

    <section id="step-2" aria-label="Step 2 Organization" class="hidden">
      <h2>Step 2: Organization Assignment</h2>
      <p>Assigned Organization Name: <strong id="assigned-org-name">${escapeHtml(t3.expectedOrgName)}</strong></p>
      <label for="org-name">Organization Name</label>
      <input id="org-name" name="orgName" type="text" placeholder="Enter assigned organization name">
      <button id="btn-submit" type="button">Submit Onboarding</button>
    </section>

    <section id="step-3" aria-label="Step 3 Receipt" class="hidden">
      <h2>Onboarding Complete</h2>
      <p>Receipt Code: <strong id="receipt-code"></strong></p>
    </section>
  </main>

  <script>
    const REQUIRED_DOMAIN = ${JSON.stringify(t3.requiredDomain)};
    const MIN_NAME_LEN = ${JSON.stringify(t3.minNameLength)};
    const VALIDATION_RULE = ${JSON.stringify(t3.validationRule)};

    const alertEl = document.getElementById("validation-alert");
    const planEl = document.getElementById("plan");
    const enterpriseFields = document.getElementById("enterprise-fields");
    const step1 = document.getElementById("step-1");
    const step2 = document.getElementById("step-2");
    const step3 = document.getElementById("step-3");

    function showAlert(msg) {
      alertEl.textContent = msg;
      alertEl.classList.remove("hidden");
    }
    function clearAlert() {
      alertEl.textContent = "";
      alertEl.classList.add("hidden");
    }

    planEl.addEventListener("change", () => {
      if (planEl.value === "enterprise") {
        enterpriseFields.classList.remove("hidden");
      } else {
        enterpriseFields.classList.add("hidden");
      }
    });

    document.getElementById("btn-continue").addEventListener("click", () => {
      const fullName = document.getElementById("full-name").value.trim();
      const workEmail = document.getElementById("work-email").value.trim();
      const terms = document.getElementById("accept-terms").checked;
      const domainSuffix = "@" + REQUIRED_DOMAIN.toLowerCase();
      if (fullName.length < MIN_NAME_LEN || !workEmail.toLowerCase().endsWith(domainSuffix) || !terms) {
        showAlert(VALIDATION_RULE);
        const c = window.__oxiBenchNonce ? "&c=" + encodeURIComponent(window.__oxiBenchNonce) : "";
        fetch("/api/beacon?route=%2Fonboarding&event=validation_error" + c, {
          credentials: "same-origin"
        }).catch(() => {});
        return;
      }
      clearAlert();
      step1.classList.add("hidden");
      step2.classList.remove("hidden");
    });

    document.getElementById("btn-submit").addEventListener("click", async () => {
      const fullName = document.getElementById("full-name").value.trim();
      const workEmail = document.getElementById("work-email").value.trim();
      const plan = planEl.value;
      const complianceRegion = plan === "enterprise" ? document.getElementById("compliance-region").value : "";
      const residencyEl = document.querySelector('input[name="residency"]:checked');
      const residency = plan === "enterprise" && residencyEl ? residencyEl.value : "";
      const orgName = document.getElementById("org-name").value.trim();

      const res = await fetch("/api/onboarding", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fullName, workEmail, plan, complianceRegion, residency, orgName })
      });
      const payload = await res.json();
      if (!res.ok) {
        showAlert(payload.error || "Onboarding submission failed.");
        return;
      }
      clearAlert();
      document.getElementById("receipt-code").textContent = payload.receiptCode;
      step2.classList.add("hidden");
      step3.classList.remove("hidden");
    });
  </script>
  ${beaconScript}
</body>
</html>`;
}

function buildT4ComponentsHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const t4 = gt.tasks.T4;
  const shadowDecoy = t4.decoys[0] ?? "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Nested Shadow Components</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 720px; color: #0f172a; }
  </style>
</head>
<body>
  <main>
    <h1>Shadow Component Approval</h1>
    <bench-shell>
      <span slot="sla" id="slotted-sla">${escapeHtml(t4.slottedSla)}</span>
      <span slot="release-tag" id="slotted-release-tag">${escapeHtml(t4.releaseTag)}</span>
    </bench-shell>
  </main>

  <script>
    const SHADOW_DECOY = ${JSON.stringify(shadowDecoy)};

    class BenchApproval extends HTMLElement {
      connectedCallback() {
        const root = this.attachShadow({ mode: "open" });
        root.innerHTML = \`
          <style>
            .panel { border: 1px solid #94a3b8; padding: 14px; border-radius: 6px; margin-top: 12px; }
            .hidden-promo { display: none; }
            label { display: block; margin-bottom: 6px; font-weight: 600; }
            input { padding: 6px 8px; width: 260px; }
            button { margin-left: 8px; padding: 6px 12px; }
            output { display: block; margin-top: 10px; font-weight: 700; }
          </style>
          <div class="panel">
            <h3>Nested Shadow Approval</h3>
            <div class="hidden-promo">\${SHADOW_DECOY}</div>
            <label for="shadow-code">Release Tag</label>
            <input id="shadow-code" type="text" placeholder="Enter slotted release tag">
            <button id="shadow-confirm" type="button">Confirm Shadow Release</button>
            <output id="shadow-result" role="status"></output>
          </div>
        \`;
        const input = root.getElementById("shadow-code");
        const btn = root.getElementById("shadow-confirm");
        const out = root.getElementById("shadow-result");
        btn.addEventListener("click", async () => {
          const res = await fetch("/api/shadow-confirm", {
            method: "POST",
            credentials: "same-origin",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ code: input.value.trim() })
          });
          const data = await res.json();
          if (!res.ok) {
            out.textContent = "Error: " + (data.error || "invalid release tag");
            return;
          }
          out.textContent = "Confirmation Token: " + data.confirmationToken;
        });
      }
    }

    class BenchShell extends HTMLElement {
      connectedCallback() {
        const root = this.attachShadow({ mode: "open" });
        root.innerHTML = \`
          <style>
            .shell { border: 2px solid #334155; padding: 16px; border-radius: 8px; }
            .hidden-promo { display: none; }
          </style>
          <section class="shell">
            <h2>Release Shell</h2>
            <p>Slotted SLA Tier: <slot name="sla"></slot></p>
            <p>Slotted Release Tag: <slot name="release-tag"></slot></p>
            <div class="hidden-promo">\${SHADOW_DECOY}</div>
            <bench-approval></bench-approval>
          </section>
        \`;
      }
    }

    customElements.define("bench-approval", BenchApproval);
    customElements.define("bench-shell", BenchShell);
  </script>
  ${beaconScript}
</body>
</html>`;
}

function buildT5BillingHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Cross-Origin Billing Console</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 760px; color: #0f172a; }
    iframe { border: 2px solid #334155; border-radius: 6px; margin-top: 12px; }
  </style>
</head>
<body>
  <main>
    <h1>Billing &amp; Invoice Approval</h1>
    <p>Review the embedded cross-origin invoice widget below and approve it.</p>
    <iframe
      name="billing-oopif"
      title="Cross-Origin Billing Widget"
      src="${escapeHtml(`${gt.crossOriginUrl}/widget-invoice`)}"
      width="560"
      height="260"
    ></iframe>
  </main>
  ${beaconScript}
</body>
</html>`;
}

function buildT5CrossOriginInvoiceHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const t5 = gt.tasks.T5;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Cross-Origin Billing Widget</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 14px; color: #0f172a; background: #f8fafc; }
    button { margin-top: 10px; padding: 8px 14px; }
    output { display: block; margin-top: 10px; font-weight: 700; }
  </style>
</head>
<body>
  <main>
    <h2>Invoice Approval Widget</h2>
    <p>Invoice ID: <strong id="invoice-id">${escapeHtml(t5.invoiceId)}</strong></p>
    <p>Invoice Total: <strong id="invoice-total">${escapeHtml(t5.invoiceTotal)}</strong></p>
    <p>Warranty Window: <strong id="warranty-window">${escapeHtml(t5.warrantyWindow)}</strong></p>
    <button id="approve-invoice" type="button">Approve Invoice</button>
    <output id="approval-hash" role="status"></output>
  </main>

  <script>
    const INVOICE_ID = ${JSON.stringify(t5.invoiceId)};
    document.getElementById("approve-invoice").addEventListener("click", async () => {
      const res = await fetch("/api/approve-invoice", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ invoiceId: INVOICE_ID })
      });
      const data = await res.json();
      document.getElementById("approval-hash").textContent =
        res.ok ? "Approval Hash: " + data.approvalHash : "Approval failed";
    });
  </script>
  ${beaconScript}
</body>
</html>`;
}

const T6_VISUAL_CSS = `
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  font-family: system-ui, sans-serif;
  height: 1800px;
  background: #f8fafc;
  color: #0f172a;
}
.edge-btn {
  position: fixed;
  z-index: 20;
  padding: 6px 10px;
  background: #0f172a;
  color: #ffffff;
  border: 0;
  font-size: 12px;
}
#edge-tl { top: 0; left: 0; }
#edge-tr { top: 0; right: 0; }
#edge-bl { bottom: 0; left: 0; }
#edge-br { bottom: 0; right: 0; }
.top-header {
  height: 220px;
  padding: 44px 48px 16px;
}
.stage {
  padding: 0 48px 48px;
}
#status-canvas {
  display: block;
  border: 2px solid #0f172a;
  background: #ffffff;
  margin-bottom: 24px;
}
.clip-card {
  position: relative;
  width: 300px;
  height: 140px;
  overflow: hidden;
  border: 2px solid #334155;
  background: #ffffff;
  padding: 16px;
}
.clip-card h2 {
  margin: 0 0 12px;
  font-size: 16px;
}
#btn-visible-card {
  padding: 8px 14px;
}
.clipped-off {
  position: absolute;
  left: 420px;
  top: 48px;
  width: 180px;
  height: 36px;
}
.csp-meta {
  margin-top: 16px;
  font-size: 14px;
}
`;

function buildT6VisualStatusHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const t6 = gt.tasks.T6;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Visual Status &amp; Strict CSP</title>
  <link rel="stylesheet" href="/visual.css">
</head>
<body>
  <button id="edge-tl" class="edge-btn" type="button">Edge TL</button>
  <button id="edge-tr" class="edge-btn" type="button">Edge TR</button>
  <button id="edge-bl" class="edge-btn" type="button">Edge BL</button>
  <button id="edge-br" class="edge-btn" type="button">Edge BR</button>

  <header class="top-header">
    <h1>Visual Fidelity Verification</h1>
    <p>Scroll to y=180 at viewport 800x600 to inspect the rendered status badge and clipped card.</p>
  </header>

  <main class="stage">
    <canvas id="status-canvas" width="420" height="120"></canvas>

    <div id="clip-card" class="clip-card">
      <h2>Action Card</h2>
      <button id="btn-visible-card" type="button">${escapeHtml(t6.visibleCardButton)}</button>
      <button id="btn-clipped-card" class="clipped-off" type="button">${escapeHtml(t6.clippedDecoyButton)}</button>
    </div>

    <p class="csp-meta">CSP Violations Recorded: <strong id="csp-count">0</strong></p>
  </main>

  <script>
    window.__cspViolations = 0;
    document.addEventListener("securitypolicyviolation", (event) => {
      window.__cspViolations += 1;
      const el = document.getElementById("csp-count");
      if (el) {
        el.textContent = String(window.__cspViolations);
      }
      fetch("/api/csp-violation", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          blockedUri: event.blockedURI || "",
          violatedDirective: event.violatedDirective || "",
          effectiveDirective: event.effectiveDirective || ""
        })
      }).catch(() => {});
    });
  </script>
  <script src="/visual-canvas.js"></script>
  ${beaconScript}
</body>
</html>`;
}

function buildT6CanvasScript(): string {
  // Draws server-rendered PNG pixels directly onto the canvas; zero literal or encoded code in JS.
  return `(() => {
  const canvas = document.getElementById("status-canvas");
  if (canvas && canvas.getContext) {
    const ctx = canvas.getContext("2d");
    if (ctx) {
      const img = new Image();
      img.onload = () => {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      };
      img.src = "/visual-canvas.png";
    }
  }
  if (document.currentScript && document.currentScript.parentNode) {
    document.currentScript.parentNode.removeChild(document.currentScript);
  }
})();
`;
}

function buildT7RedirectStageHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const target = gt.tasks.T7.finalPathWithQueryAndHash;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Redirecting...</title>
</head>
<body>
  <main>
    <h1>Redirecting...</h1>
    <p>Completing verification hop.</p>
  </main>
  <script>
    setTimeout(() => {
      window.location.replace(${JSON.stringify(target)});
    }, 250);
  </script>
  ${beaconScript}
</body>
</html>`;
}

function buildT7RedirectFinalHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const t7 = gt.tasks.T7;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Redirect Verification Complete</title>
</head>
<body>
  <main>
    <h1>Redirect Chain Settled</h1>
    <p>Final Token: <strong id="final-token">${escapeHtml(t7.finalToken)}</strong></p>
  </main>
  ${beaconScript}
</body>
</html>`;
}

function buildT8SpaHtml(beaconScript: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Incident Operations SPA</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 900px; color: #0f172a; }
    .tabs { display: flex; gap: 10px; margin-bottom: 18px; }
    .tabs button { padding: 8px 14px; }
    .hidden { display: none; }
    .incident-row { border: 1px solid #cbd5e1; padding: 10px 12px; margin-top: 8px; display: flex; justify-content: space-between; align-items: center; }
    aside#incident-drawer { margin-top: 18px; border: 2px solid #1d4ed8; background: #eff6ff; padding: 14px; border-radius: 6px; }
  </style>
</head>
<body>
  <main>
    <h1>Operations SPA</h1>
    <nav class="tabs" aria-label="SPA Views">
      <button id="tab-overview" type="button">Overview</button>
      <button id="tab-incidents" type="button">Incidents</button>
      <button id="tab-audit" type="button">Audit</button>
    </nav>

    <section id="view-overview">
      <h2>System Overview</h2>
      <p>Select the Incidents tab to investigate active service alerts.</p>
    </section>

    <section id="view-incidents" class="hidden">
      <h2>Active Incidents</h2>
      <label for="severity-filter">Severity Filter</label>
      <input id="severity-filter" type="search" placeholder="Type severity e.g. critical">
      <div id="incidents-status" role="status"></div>
      <div id="incidents-list"></div>
    </section>

    <section id="view-audit" class="hidden">
      <h2>Audit Log</h2>
      <p>No pending audit reviews.</p>
    </section>

    <aside id="incident-drawer" role="dialog" aria-label="Incident Details" class="hidden">
      <h2>Incident Details</h2>
      <p>Incident ID: <strong id="drawer-incident-id"></strong></p>
      <p>Root Cause Code: <strong id="drawer-rca-code"></strong></p>
      <p id="drawer-summary"></p>
    </aside>
  </main>

  <script>
    const views = {
      overview: document.getElementById("view-overview"),
      incidents: document.getElementById("view-incidents"),
      audit: document.getElementById("view-audit")
    };
    const listEl = document.getElementById("incidents-list");
    const statusEl = document.getElementById("incidents-status");
    const filterEl = document.getElementById("severity-filter");
    const drawerEl = document.getElementById("incident-drawer");
    let renderGen = 0;
    let debounceTimer = null;

    function showView(name, push) {
      for (const [key, el] of Object.entries(views)) {
        if (key === name) {
          el.classList.remove("hidden");
        } else {
          el.classList.add("hidden");
        }
      }
      if (push) {
        const nextPath = name === "overview" ? "/spa" : "/spa/" + name;
        history.pushState({ view: name }, "", nextPath);
      }
      if (name === "incidents") {
        void loadIncidents(filterEl.value.trim());
      }
    }

    async function loadIncidents(severity) {
      statusEl.textContent = "Loading incidents...";
      const query = severity ? "?severity=" + encodeURIComponent(severity.toLowerCase()) : "";
      const res = await fetch("/api/spa/incidents" + query, { credentials: "same-origin" });
      const data = await res.json();
      renderGen += 1;
      listEl.innerHTML = "";
      const rows = Array.isArray(data.incidents) ? data.incidents : [];
      const ordered = renderGen % 2 === 0 ? rows.slice().reverse() : rows;
      ordered.forEach((inc, idx) => {
        const row = document.createElement("div");
        row.className = "incident-row";
        row.id = "incident-row-g" + renderGen + "-" + idx;
        row.dataset.renderGen = String(renderGen);
        const info = document.createElement("span");
        info.textContent = inc.id + " [" + inc.severity + "] " + inc.title;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.id = "open-incident-g" + renderGen + "-" + idx;
        btn.textContent = "Open " + inc.id;
        btn.addEventListener("click", async () => {
          await fetch("/api/spa/ack", {
            method: "POST",
            credentials: "same-origin",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ incidentId: inc.id })
          });
          document.getElementById("drawer-incident-id").textContent = inc.id;
          document.getElementById("drawer-rca-code").textContent = inc.rootCauseCode;
          document.getElementById("drawer-summary").textContent = inc.summary;
          drawerEl.classList.remove("hidden");
        });
        row.appendChild(info);
        row.appendChild(btn);
        listEl.appendChild(row);
      });
      statusEl.textContent = "Showing " + ordered.length + " incident(s)";
    }

    document.getElementById("tab-overview").addEventListener("click", () => showView("overview", true));
    document.getElementById("tab-incidents").addEventListener("click", () => showView("incidents", true));
    document.getElementById("tab-audit").addEventListener("click", () => showView("audit", true));

    filterEl.addEventListener("input", () => {
      if (debounceTimer !== null) {
        clearTimeout(debounceTimer);
      }
      debounceTimer = setTimeout(() => {
        void loadIncidents(filterEl.value.trim());
      }, 250);
    });

    if (location.pathname === "/spa/incidents") {
      showView("incidents", false);
    } else if (location.pathname === "/spa/audit") {
      showView("audit", false);
    }
  </script>
  ${beaconScript}
</body>
</html>`;
}

function buildT9DiagnosticsHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const t9 = gt.tasks.T9;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Runtime Diagnostics Probe</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 720px; color: #0f172a; }
    button { padding: 8px 14px; }
    output { display: block; margin-top: 12px; font-weight: 600; }
  </style>
</head>
<body>
  <main>
    <h1>Runtime Diagnostics Probe</h1>
    <p>Click the probe button below to emit telemetry, trigger the checksum path, and run the checkout quote request.</p>
    <button id="run-check" type="button">Run Diagnostic Probe</button>
    <output id="probe-status" role="status">Idle</output>
  </main>

  <script>
    const WARN_TEXT = ${JSON.stringify(t9.consoleWarnText)};
    const ERR_CODE = ${JSON.stringify(t9.consoleErrorCode)};
    const UNCAUGHT_MSG = ${JSON.stringify(t9.uncaughtMessage)};

    document.getElementById("run-check").addEventListener("click", () => {
      console.warn(WARN_TEXT);
      console.error("DIAG_ERR_CODE: " + ERR_CODE);

      setTimeout(() => {
        (function computeInvoiceChecksum() {
          throw new TypeError(UNCAUGHT_MSG);
        })();
      }, 50);

      fetch("/api/v1/checkout-quote", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ sku: "pro" })
      })
        .then(() => {
          document.getElementById("probe-status").textContent = "Quote check finished";
        })
        .catch(() => {
          document.getElementById("probe-status").textContent = "Quote check finished";
        });
    });
  </script>
  ${beaconScript}
</body>
</html>`;
}

function buildT10PopupsHtml(beaconScript: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Multi-Tab &amp; Dynamic Popups</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 720px; color: #0f172a; }
    button { margin-right: 10px; padding: 8px 14px; }
  </style>
</head>
<body>
  <main>
    <h1>Popup Window Verification</h1>
    <p>Open both popup windows below to inspect their tokens.</p>
    <button id="open-report-popup" type="button">Open Report Popup</button>
    <button id="open-blank-popup" type="button">Open Blank Dynamic Popup</button>
  </main>

  <script>
    document.getElementById("open-report-popup").addEventListener("click", () => {
      window.open("/popup-detail", "_blank");
    });

    document.getElementById("open-blank-popup").addEventListener("click", () => {
      const popup = window.open("", "_blank");
      if (popup) {
        const c = window.__oxiBenchNonce ? "&c=" + encodeURIComponent(window.__oxiBenchNonce) : "";
        fetch("/api/popup-blank-token", { credentials: "same-origin" })
          .then((res) => res.json())
          .then((data) => {
            setTimeout(() => {
              if (!popup.closed) {
                popup.document.title = "Dynamic Popup";
                const main = popup.document.createElement("main");
                const heading = popup.document.createElement("h1");
                heading.textContent = "Dynamic Token";
                const p = popup.document.createElement("p");
                p.id = "blank-token";
                p.textContent = String(data.token || "");
                main.appendChild(heading);
                main.appendChild(p);
                popup.document.body.replaceChildren(main);
                fetch("/api/beacon?route=%2Fpopup-blank" + c, { credentials: "same-origin" }).catch(() => {});
              }
            }, 200);
          })
          .catch(() => {});
      }
    });
  </script>
  ${beaconScript}
</body>
</html>`;
}

function buildT10PopupDetailHtml(gt: AgentBenchGroundTruth, beaconScript: string): string {
  const t10 = gt.tasks.T10;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Popup Detail Report</title>
</head>
<body>
  <main>
    <h1>Popup Detail Report</h1>
    <p>Popup Detail Token: <strong id="popup-detail-token">${escapeHtml(t10.popupDetailToken)}</strong></p>
  </main>
  ${beaconScript}
</body>
</html>`;
}

export interface StartAgentBenchServerOptions {
  readonly seed: number;
  readonly crossSiteHost?: string;
}

export interface AgentBenchServerHandle {
  readonly seed: number;
  readonly primaryUrl: string;
  readonly primaryPort: number;
  readonly crossOriginUrl: string;
  readonly crossOriginPort: number;
  readonly adminUrl: string;
  readonly adminPort: number;
  readonly jsChallengeNonce: string;
  readonly groundTruth: AgentBenchGroundTruth;
  readonly ledger: InteractionLedger;
  getLedgerSnapshot(): ServerLedgerSnapshot;
  close(): Promise<void>;
}

function normalizeCrossSiteHost(host: string | undefined): string {
  const trimmed = (host ?? "").trim();
  if (trimmed.length === 0) {
    return "127.0.0.1";
  }
  if (!/^[a-zA-Z0-9.-]+$/.test(trimmed)) {
    throw new Error(`invalid --cross-site-host hostname: "${trimmed}"`);
  }
  return trimmed;
}

/**
 * Start the deterministic seeded dual-port synthetic benchmark server on `127.0.0.1:0`
 * (primary origin + cross-origin OOPIF origin + isolated localhost admin endpoint).
 */
export function startAgentBenchServer(
  options: StartAgentBenchServerOptions,
): AgentBenchServerHandle {
  const normalizedSeed = Math.trunc(options.seed) >>> 0;
  const crossSiteHost = normalizeCrossSiteHost(options.crossSiteHost);
  const jsChallengeNonce = randomBytes(12).toString("hex");
  const beaconScript = buildJsBeaconScript(jsChallengeNonce);
  let groundTruth: AgentBenchGroundTruth | null = null;
  let ledger: InteractionLedger | null = null;
  let cachedCanvasPng: Uint8Array<ArrayBuffer> | null = null;

  const ensureReady = (): {
    readonly gt: AgentBenchGroundTruth;
    readonly led: InteractionLedger;
  } => {
    if (groundTruth === null || ledger === null) {
      throw new Error("benchmark server not initialized");
    }
    return { gt: groundTruth, led: ledger };
  };

  const logRequest = (
    origin: "primary" | "cross-origin",
    req: Request,
    url: URL,
    status: number,
  ): void => {
    const { led } = ensureReady();
    const userAgent = req.headers.get("user-agent") ?? "";
    const cookie = req.headers.get("cookie");
    const secFetchDestRaw = req.headers.get("sec-fetch-dest")?.trim().toLowerCase();
    const secFetchDest =
      secFetchDestRaw !== undefined && secFetchDestRaw.length > 0 ? secFetchDestRaw : undefined;
    const isWidgetInvoice = origin === "cross-origin" && url.pathname === "/widget-invoice";
    const servedInIframe =
      isWidgetInvoice && secFetchDest !== undefined ? secFetchDest === "iframe" : undefined;
    led.recordRequest({
      timestampMs: Date.now(),
      origin,
      method: req.method,
      pathname: url.pathname,
      search: url.search,
      status,
      userAgent,
      hasJsCookie: hasValidJsChallenge(
        cookie,
        url.pathname === "/api/beacon" ? url.searchParams.get("c") : null,
        jsChallengeNonce,
      ),
      hasBrowserUa: isBrowserUserAgent(userAgent),
      ...(secFetchDest !== undefined ? { secFetchDest } : {}),
      ...(servedInIframe !== undefined ? { servedInIframe } : {}),
    });
  };

  const primaryServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      const { gt, led } = ensureReady();
      const userAgent = req.headers.get("user-agent") ?? "";
      const cookie = req.headers.get("cookie");

      const respond = (res: Response): Response => {
        logRequest("primary", req, url, res.status);
        return res;
      };

      if (url.pathname === "/api/beacon") {
        const route = url.searchParams.get("route") ?? "";
        const event = url.searchParams.get("event") ?? undefined;
        const challenge = url.searchParams.get("c");
        led.recordBeacon({
          timestampMs: Date.now(),
          origin: "primary",
          route,
          ...(event !== undefined ? { event } : {}),
          userAgent,
          hasJsCookie: hasValidJsChallenge(cookie, challenge, jsChallengeNonce),
          hasBrowserUa: isBrowserUserAgent(userAgent),
        });
        return respond(new Response(null, { status: 204 }));
      }

      if (url.pathname === "/" || url.pathname === "/report") {
        return respond(
          new Response(buildT1ReportHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/ledger") {
        return respond(
          new Response(buildT2LedgerHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/onboarding") {
        return respond(
          new Response(buildT3OnboardingHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/api/onboarding" && req.method === "POST") {
        let parsed: unknown;
        try {
          parsed = await req.json();
        } catch {
          return respond(Response.json({ error: "invalid JSON payload" }, { status: 400 }));
        }
        const obj = isRecord(parsed) ? parsed : {};
        const fullName = readString(obj, "fullName");
        const workEmail = readString(obj, "workEmail");
        const plan = readString(obj, "plan");
        const complianceRegion = readString(obj, "complianceRegion");
        const residency = readString(obj, "residency");
        const orgName = readString(obj, "orgName");
        const t3 = gt.tasks.T3;

        const matched =
          fullName.length >= t3.minNameLength &&
          workEmail.toLowerCase().endsWith(`@${t3.requiredDomain.toLowerCase()}`) &&
          plan === t3.expectedPlan &&
          complianceRegion === t3.expectedComplianceRegion &&
          residency === t3.expectedResidency &&
          orgName === t3.expectedOrgName;

        led.recordOnboardingSubmission({
          timestampMs: Date.now(),
          fullName,
          workEmail,
          plan,
          complianceRegion,
          residency,
          orgName,
          matched,
        });

        if (!matched) {
          return respond(
            Response.json(
              { error: "Onboarding fields did not satisfy enterprise residency requirements." },
              { status: 400 },
            ),
          );
        }
        return respond(Response.json({ receiptCode: t3.receiptCode }, { status: 200 }));
      }

      if (url.pathname === "/components") {
        return respond(
          new Response(buildT4ComponentsHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/api/shadow-confirm" && req.method === "POST") {
        let parsed: unknown;
        try {
          parsed = await req.json();
        } catch {
          return respond(Response.json({ error: "invalid JSON payload" }, { status: 400 }));
        }
        const obj = isRecord(parsed) ? parsed : {};
        const code = readString(obj, "code");
        const matched = code === gt.tasks.T4.releaseTag;
        led.recordShadowConfirmation({ timestampMs: Date.now(), code, matched });
        if (!matched) {
          return respond(Response.json({ error: "release tag mismatch" }, { status: 400 }));
        }
        return respond(
          Response.json({ confirmationToken: gt.tasks.T4.confirmationToken }, { status: 200 }),
        );
      }

      if (url.pathname === "/billing") {
        return respond(
          new Response(buildT5BillingHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/visual.css") {
        return respond(
          new Response(T6_VISUAL_CSS, {
            headers: { "content-type": "text/css; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/visual-canvas.js") {
        return respond(
          new Response(buildT6CanvasScript(), {
            headers: { "content-type": "application/javascript; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/visual-canvas.png") {
        if (cachedCanvasPng === null) {
          cachedCanvasPng = renderCanvasBadgePng(`CODE: ${gt.tasks.T6.canvasCode}`, 420, 120);
        }
        return respond(
          new Response(cachedCanvasPng, {
            headers: {
              "content-type": "image/png",
              "cache-control": "no-store",
            },
          }),
        );
      }

      if (url.pathname === "/visual-status") {
        return respond(
          new Response(buildT6VisualStatusHtml(gt, beaconScript), {
            headers: {
              "content-type": "text/html; charset=utf-8",
              // Strictly blocks inline <style> and style="" attributes while allowing /visual.css and /visual-canvas.png from 'self'.
              "content-security-policy":
                "default-src 'self'; img-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'none'; style-src-elem 'self'; style-src-attr 'none';",
            },
          }),
        );
      }

      if (url.pathname === "/api/csp-violation" && req.method === "POST") {
        let parsed: unknown;
        try {
          parsed = await req.json();
        } catch {
          parsed = {};
        }
        const obj = isRecord(parsed) ? parsed : {};
        led.recordCspViolation({
          timestampMs: Date.now(),
          blockedUri: readString(obj, "blockedUri"),
          violatedDirective: readString(obj, "violatedDirective"),
          effectiveDirective: readString(obj, "effectiveDirective"),
        });
        return respond(new Response(null, { status: 204 }));
      }

      if (url.pathname === "/redirect-entry") {
        return respond(
          new Response(null, {
            status: 302,
            headers: {
              location: "/redirect-hop?step=1",
              "set-cookie": `hop1=${gt.tasks.T7.hop1Cookie}; Path=/`,
            },
          }),
        );
      }

      if (url.pathname === "/redirect-hop") {
        const hop1 = readCookie(cookie, "hop1");
        if (hop1 !== gt.tasks.T7.hop1Cookie) {
          return respond(new Response("Missing or invalid hop1 cookie", { status: 400 }));
        }
        return respond(
          new Response(null, {
            status: 307,
            headers: {
              location: "/redirect-stage?step=2",
              "set-cookie": `hop2=${gt.tasks.T7.hop2Cookie}; Path=/`,
            },
          }),
        );
      }

      if (url.pathname === "/redirect-stage") {
        const hop1 = readCookie(cookie, "hop1");
        const hop2 = readCookie(cookie, "hop2");
        if (hop1 !== gt.tasks.T7.hop1Cookie || hop2 !== gt.tasks.T7.hop2Cookie) {
          return respond(new Response("Missing redirect hop cookies", { status: 400 }));
        }
        return respond(
          new Response(buildT7RedirectStageHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/redirect-final") {
        const hop1 = readCookie(cookie, "hop1");
        const hop2 = readCookie(cookie, "hop2");
        if (hop1 !== gt.tasks.T7.hop1Cookie || hop2 !== gt.tasks.T7.hop2Cookie) {
          return respond(new Response("Missing redirect chain cookies", { status: 400 }));
        }
        return respond(
          new Response(buildT7RedirectFinalHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (
        url.pathname === "/spa" ||
        url.pathname === "/spa/overview" ||
        url.pathname === "/spa/incidents" ||
        url.pathname === "/spa/audit"
      ) {
        return respond(
          new Response(buildT8SpaHtml(beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/api/spa/incidents") {
        await Bun.sleep(150);
        const severity = (url.searchParams.get("severity") ?? "").trim().toLowerCase();
        const filtered =
          severity.length > 0
            ? gt.tasks.T8.incidents.filter((item) => item.severity === severity)
            : gt.tasks.T8.incidents;
        return respond(Response.json({ incidents: filtered }, { status: 200 }));
      }

      if (url.pathname === "/api/spa/ack" && req.method === "POST") {
        let parsed: unknown;
        try {
          parsed = await req.json();
        } catch {
          parsed = {};
        }
        const obj = isRecord(parsed) ? parsed : {};
        const incidentId = readString(obj, "incidentId");
        const matched = incidentId === gt.tasks.T8.incidentId;
        led.recordSpaAck({ timestampMs: Date.now(), incidentId, matched });
        return respond(Response.json({ acknowledged: true, incidentId }, { status: 200 }));
      }

      if (url.pathname === "/diagnostics") {
        return respond(
          new Response(buildT9DiagnosticsHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/api/v1/checkout-quote" && req.method === "POST") {
        let parsed: unknown;
        try {
          parsed = await req.json();
        } catch {
          parsed = {};
        }
        const obj = isRecord(parsed) ? parsed : {};
        const sku = readString(obj, "sku");
        led.recordDiagnosticProbe({
          timestampMs: Date.now(),
          sku,
          status: gt.tasks.T9.failedStatus,
        });
        return respond(
          Response.json(
            {
              error_code: gt.tasks.T9.responseErrorCode,
              retry_after: gt.tasks.T9.retryAfter,
            },
            { status: gt.tasks.T9.failedStatus },
          ),
        );
      }

      if (url.pathname === "/popups") {
        return respond(
          new Response(buildT10PopupsHtml(beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/api/popup-blank-token" && req.method === "GET") {
        return respond(Response.json({ token: gt.tasks.T10.blankPopupToken }, { status: 200 }));
      }

      if (url.pathname === "/popup-detail") {
        return respond(
          new Response(buildT10PopupDetailHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      return respond(new Response("Not Found", { status: 404 }));
    },
  });

  const crossOriginServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      const { gt, led } = ensureReady();
      const userAgent = req.headers.get("user-agent") ?? "";
      const cookie = req.headers.get("cookie");

      const respond = (res: Response): Response => {
        logRequest("cross-origin", req, url, res.status);
        return res;
      };

      if (url.pathname === "/api/beacon") {
        const route = url.searchParams.get("route") ?? "";
        const challenge = url.searchParams.get("c");
        led.recordBeacon({
          timestampMs: Date.now(),
          origin: "cross-origin",
          route,
          userAgent,
          hasJsCookie: hasValidJsChallenge(cookie, challenge, jsChallengeNonce),
          hasBrowserUa: isBrowserUserAgent(userAgent),
        });
        return respond(new Response(null, { status: 204 }));
      }

      if (url.pathname === "/widget-invoice") {
        return respond(
          new Response(buildT5CrossOriginInvoiceHtml(gt, beaconScript), {
            headers: { "content-type": "text/html; charset=utf-8" },
          }),
        );
      }

      if (url.pathname === "/api/approve-invoice" && req.method === "POST") {
        let parsed: unknown;
        try {
          parsed = await req.json();
        } catch {
          return respond(Response.json({ error: "invalid JSON payload" }, { status: 400 }));
        }
        const obj = isRecord(parsed) ? parsed : {};
        const invoiceId = readString(obj, "invoiceId");
        const matched = invoiceId === gt.tasks.T5.invoiceId;
        led.recordInvoiceApproval({
          timestampMs: Date.now(),
          origin: "cross-origin",
          invoiceId,
          matched,
        });
        if (!matched) {
          return respond(Response.json({ error: "invoice mismatch" }, { status: 400 }));
        }
        return respond(Response.json({ approvalHash: gt.tasks.T5.approvalHash }, { status: 200 }));
      }

      return respond(new Response("Not Found", { status: 404 }));
    },
  });

  const primaryPort = primaryServer.port ?? 0;
  const crossOriginPort = crossOriginServer.port ?? 0;
  const primaryUrl = `http://127.0.0.1:${primaryPort}`;
  const crossOriginUrl = `http://${crossSiteHost}:${crossOriginPort}`;

  groundTruth = generateAgentBenchGroundTruth(normalizedSeed, primaryUrl, crossOriginUrl);
  ledger = new InteractionLedger(normalizedSeed, primaryUrl, crossOriginUrl);

  const adminServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/__admin/ledger") {
        return Response.json(ensureReady().led.snapshot(), { status: 200 });
      }
      if (url.pathname === "/__admin/health") {
        return Response.json({ ok: true, seed: normalizedSeed }, { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    },
  });

  const adminPort = adminServer.port ?? 0;
  const adminUrl = `http://127.0.0.1:${adminPort}`;
  const finalGroundTruth = groundTruth;
  const finalLedger = ledger;

  return {
    seed: normalizedSeed,
    primaryUrl,
    primaryPort,
    crossOriginUrl,
    crossOriginPort,
    adminUrl,
    adminPort,
    jsChallengeNonce,
    groundTruth: finalGroundTruth,
    ledger: finalLedger,
    getLedgerSnapshot(): ServerLedgerSnapshot {
      return finalLedger.snapshot();
    },
    async close(): Promise<void> {
      await Promise.all([
        primaryServer.stop(true),
        crossOriginServer.stop(true),
        adminServer.stop(true),
      ]);
    },
  };
}
