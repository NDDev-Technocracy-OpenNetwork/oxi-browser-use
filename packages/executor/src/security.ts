// SPDX-License-Identifier: Apache-2.0

import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { MAX_UNIX_SOCKET_PATH_BYTES } from "./contract.generated.ts";

/** Maximum Unix domain socket path byte length portable across Linux and macOS (`sun_path`). */
export { MAX_UNIX_SOCKET_PATH_BYTES };

/** Chromium launch flags strictly forbidden by security & sandbox invariants. */
export const FORBIDDEN_CHROMIUM_ARGS = [
  "--no-sandbox",
  "--disable-setuid-sandbox",
  "--disable-namespace-sandbox",
  "--disable-seccomp-filter-sandbox",
  "--disable-gpu-sandbox",
  "--no-zygote",
  "--single-process",
  "--remote-debugging-port",
  "--remote-debugging-address",
  "--disable-web-security",
  "--allow-running-insecure-content",
  "--disable-site-isolation-trials",
] as const;

const FORBIDDEN_DISABLED_FEATURES = ["siteperprocess", "isolateorigins"] as const;

const REMOTE_DEBUGGING_PORT_FLAG = "--remote-debugging-port";
const REMOTE_DEBUGGING_ADDRESS_FLAG = "--remote-debugging-address";
const ALLOWED_LOOPBACK_DEBUGGING_ADDRESSES = new Set(["127.0.0.1", "::1"]);

const MAX_SYMLINK_DEPTH = 16;

function isPathInsideRoot(realRoot: string, targetPath: string): boolean {
  if (targetPath === realRoot) {
    return true;
  }
  const prefix = realRoot.endsWith(sep) ? realRoot : `${realRoot}${sep}`;
  return targetPath.startsWith(prefix);
}

function isEnoent(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { readonly code?: unknown }).code === "ENOENT"
  );
}

function resolveDanglingTarget(realRoot: string, linkPath: string, depth: number): string {
  if (depth > MAX_SYMLINK_DEPTH) {
    throw new Error("artifact path exceeds maximum symlink resolution depth");
  }
  const rawTarget = readlinkSync(linkPath);
  const nextPath = resolve(dirname(linkPath), rawTarget);
  if (!isPathInsideRoot(realRoot, nextPath)) {
    throw new Error("artifact path escapes session boundary via symlink");
  }
  try {
    const stat = lstatSync(nextPath);
    if (stat.isSymbolicLink()) {
      return resolveDanglingTarget(realRoot, nextPath, depth + 1);
    }
    const resolved = realpathSync(nextPath);
    if (!isPathInsideRoot(realRoot, resolved)) {
      throw new Error("artifact path escapes session boundary via symlink");
    }
    return resolved;
  } catch (error) {
    if (!isEnoent(error)) {
      throw error;
    }
    verifyDeepestExistingAncestor(realRoot, nextPath);
    return nextPath;
  }
}

function verifyDeepestExistingAncestor(realRoot: string, candidatePath: string): void {
  let cursor = dirname(candidatePath);
  while (cursor.length > 0 && cursor !== dirname(cursor)) {
    try {
      const realCursor = realpathSync(cursor);
      if (!isPathInsideRoot(realRoot, realCursor)) {
        throw new Error("artifact path escapes session boundary via ancestor symlink");
      }
      return;
    } catch (error) {
      if (!isEnoent(error)) {
        throw error;
      }
      cursor = dirname(cursor);
    }
  }
  throw new Error("artifact path escapes session boundary");
}

/**
 * Resolve a user-supplied relative artifact path strictly within `artifactRoot`,
 * rejecting lexical traversal, absolute paths, NUL bytes, and existing or dangling
 * symlink escapes outside the canonical session directory.
 */
export function resolveContainedArtifactPath(artifactRoot: string, userRelPath: string): string {
  if (artifactRoot.length === 0 || artifactRoot.includes("\0")) {
    throw new Error("invalid artifact root");
  }
  if (userRelPath.length === 0 || userRelPath.includes("\0")) {
    throw new Error("artifact path must be a non-empty relative path without NUL bytes");
  }
  if (isAbsolute(userRelPath)) {
    throw new Error("artifact path escapes session boundary");
  }

  const realRoot = realpathSync(artifactRoot);
  const lexicalCandidate = resolve(realRoot, userRelPath);
  const rel = relative(realRoot, lexicalCandidate);
  if (rel.startsWith("..") || rel === ".." || isAbsolute(rel)) {
    throw new Error("artifact path escapes session boundary");
  }
  if (rel.length === 0) {
    return realRoot;
  }

  const segments = rel.split(sep).filter((segment) => segment.length > 0);
  let current = realRoot;

  for (let i = 0; i < segments.length; i += 1) {
    const segment = segments[i];
    if (segment === undefined || segment === "..") {
      throw new Error("artifact path escapes session boundary");
    }
    const next = join(current, segment);
    try {
      const stat = lstatSync(next);
      if (stat.isSymbolicLink()) {
        try {
          const resolved = realpathSync(next);
          if (!isPathInsideRoot(realRoot, resolved)) {
            throw new Error("artifact path escapes session boundary via symlink");
          }
          current = resolved;
        } catch (realpathError) {
          if (!isEnoent(realpathError)) {
            throw realpathError;
          }
          current = resolveDanglingTarget(realRoot, next, 1);
        }
      } else {
        current = next;
      }
    } catch (error) {
      if (!isEnoent(error)) {
        throw error;
      }
      const remaining = segments.slice(i);
      const finalCandidate = resolve(current, ...remaining);
      if (!isPathInsideRoot(realRoot, finalCandidate)) {
        throw new Error("artifact path escapes session boundary", { cause: error });
      }
      return finalCandidate;
    }
  }

  if (!isPathInsideRoot(realRoot, current)) {
    throw new Error("artifact path escapes session boundary");
  }
  return current;
}

/**
 * Sanitize a browser-suggested filename into a single safe basename with no path separators.
 */
export function sanitizeArtifactFilename(rawName: string, fallback = "download.bin"): string {
  const withoutNulls = rawName.replaceAll("\0", "");
  const segments = withoutNulls.split(/[\\/]+/).filter((part) => part.length > 0);
  const last = segments.at(-1) ?? "";
  if (/^\.+$/.test(last)) {
    return fallback;
  }
  const cleaned = last
    .replaceAll("..", "_")
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .replace(/^\.+/, "");
  if (cleaned.length === 0 || !/[a-zA-Z0-9]/.test(cleaned)) {
    return fallback;
  }
  return cleaned.slice(0, 180);
}

/**
 * Build the minimal allowlisted environment passed to an isolated Bun executor subprocess.
 */
export function buildMinimalExecutorEnv(artifactsDir: string): Record<string, string> {
  return {
    NO_COLOR: "1",
    TMPDIR: artifactsDir,
    TEMP: artifactsDir,
    TMP: artifactsDir,
    BUN_RUNTIME_TRANSPILER_CACHE_PATH: "0",
  };
}

/**
 * Validate a session token used on the per-session CDP Unix socket path (`/session/<token>`).
 * Requires at least 128 bits of hex/base64url entropy (22+ URL-safe chars, no path separators).
 */
export function validateSessionToken(token: string): string {
  if (token.length < 22 || token.length > 128 || !/^[A-Za-z0-9_-]+$/.test(token)) {
    throw new Error("invalid session token: expected 128-bit URL-safe token");
  }
  return token;
}

/**
 * Validate an `AF_UNIX` socket path before connecting: rejects NUL bytes, oversized `sun_path`,
 * and symlinked socket paths.
 */
export function validateUnixSocketPath(socketPath: string): string {
  if (socketPath.length === 0 || socketPath.includes("\0")) {
    throw new Error("invalid Unix socket path");
  }
  const byteLength = Buffer.byteLength(socketPath, "utf8");
  if (byteLength > MAX_UNIX_SOCKET_PATH_BYTES) {
    throw new Error(
      `Unix socket path exceeds portable sun_path limit (${byteLength} > ${MAX_UNIX_SOCKET_PATH_BYTES} bytes)`,
    );
  }
  const stat = lstatSync(socketPath);
  if (stat.isSymbolicLink()) {
    throw new Error("refusing to connect to symlinked CDP socket path");
  }
  if (!stat.isSocket()) {
    throw new Error("CDP socket path is not a Unix domain socket");
  }
  return socketPath;
}

export interface SandboxedChromiumLaunchOptions {
  readonly chromiumSandbox?: boolean;
  readonly args?: readonly string[];
  /**
   * Explicitly opt in to ephemeral loopback-only remote debugging (`--remote-debugging-port=0`
   * paired with `--remote-debugging-address=127.0.0.1` or `::1`).
   * Defaults to `false` (fail-closed: all remote-debugging flags are rejected).
   */
  readonly allowLoopbackRemoteDebugging?: boolean;
}

/**
 * Enforce sandbox and profile-isolation invariants on Chromium launch arguments.
 */
export function assertSandboxedChromiumLaunch(options: SandboxedChromiumLaunchOptions): void {
  if (options.chromiumSandbox === false) {
    throw new Error("security invariant violated: chromiumSandbox must remain true");
  }
  const allowLoopbackRemoteDebugging = options.allowLoopbackRemoteDebugging === true;
  const args = options.args ?? [];
  let remoteDebuggingPortCount = 0;
  let remoteDebuggingAddressCount = 0;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) {
      continue;
    }
    const normalized = arg.trim().toLowerCase();

    if (
      allowLoopbackRemoteDebugging &&
      (normalized === REMOTE_DEBUGGING_PORT_FLAG ||
        normalized.startsWith(`${REMOTE_DEBUGGING_PORT_FLAG}=`))
    ) {
      remoteDebuggingPortCount += 1;
      if (remoteDebuggingPortCount > 1) {
        throw new Error(
          `security invariant violated: duplicate Chromium argument "${REMOTE_DEBUGGING_PORT_FLAG}"`,
        );
      }
      const value =
        arg.trim() !== arg
          ? undefined
          : normalized === REMOTE_DEBUGGING_PORT_FLAG
            ? args[i + 1]
            : arg.slice(arg.indexOf("=") + 1);
      if (value !== "0") {
        throw new Error(
          `security invariant violated: loopback remote debugging requires "${REMOTE_DEBUGGING_PORT_FLAG}=0", got "${arg}"${
            normalized === REMOTE_DEBUGGING_PORT_FLAG && value !== undefined ? ` "${value}"` : ""
          }`,
        );
      }
      continue;
    }

    if (
      allowLoopbackRemoteDebugging &&
      (normalized === REMOTE_DEBUGGING_ADDRESS_FLAG ||
        normalized.startsWith(`${REMOTE_DEBUGGING_ADDRESS_FLAG}=`))
    ) {
      remoteDebuggingAddressCount += 1;
      if (remoteDebuggingAddressCount > 1) {
        throw new Error(
          `security invariant violated: duplicate Chromium argument "${REMOTE_DEBUGGING_ADDRESS_FLAG}"`,
        );
      }
      const value =
        arg.trim() !== arg
          ? undefined
          : normalized === REMOTE_DEBUGGING_ADDRESS_FLAG
            ? args[i + 1]
            : arg.slice(arg.indexOf("=") + 1);
      if (value === undefined || !ALLOWED_LOOPBACK_DEBUGGING_ADDRESSES.has(value)) {
        throw new Error(
          `security invariant violated: loopback remote debugging requires "${REMOTE_DEBUGGING_ADDRESS_FLAG}=127.0.0.1" or "::1", got "${arg}"${
            normalized === REMOTE_DEBUGGING_ADDRESS_FLAG && value !== undefined ? ` "${value}"` : ""
          }`,
        );
      }
      continue;
    }

    for (const forbidden of FORBIDDEN_CHROMIUM_ARGS) {
      if (normalized === forbidden || normalized.startsWith(`${forbidden}=`)) {
        throw new Error(`security invariant violated: forbidden Chromium argument "${arg}"`);
      }
    }
    if (normalized.startsWith("--user-data-dir")) {
      throw new Error(
        "security invariant violated: do not pass --user-data-dir directly; use isolated temporary profiles",
      );
    }
    let disabledFeatureList: string | undefined;
    if (normalized.startsWith("--disable-features=")) {
      disabledFeatureList = normalized.slice("--disable-features=".length);
    } else if (normalized === "--disable-features") {
      disabledFeatureList = args[i + 1]?.trim().toLowerCase();
    }
    if (
      disabledFeatureList !== undefined &&
      FORBIDDEN_DISABLED_FEATURES.some((feature) => disabledFeatureList.includes(feature))
    ) {
      throw new Error(
        `security invariant violated: forbidden Chromium --disable-features value "${arg}"`,
      );
    }
  }

  if (allowLoopbackRemoteDebugging && remoteDebuggingPortCount !== remoteDebuggingAddressCount) {
    throw new Error(
      `security invariant violated: "${REMOTE_DEBUGGING_PORT_FLAG}=0" must be paired with "${REMOTE_DEBUGGING_ADDRESS_FLAG}=127.0.0.1" or "::1"`,
    );
  }
}

const SECRET_PATTERNS: readonly { readonly pattern: RegExp; readonly replacement: string }[] = [
  // PEM private key blocks (complete or truncated)
  {
    pattern:
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    replacement: "[REDACTED]",
  },
  // URL embedded userinfo (`scheme://user:pass@host`)
  {
    pattern: /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/@"'<>]+@/gi,
    replacement: "$1[REDACTED]@",
  },
  // Auth scheme tokens (`Bearer`, `Basic`, `Digest`, `Negotiate`)
  {
    pattern: /\b(Bearer|Basic|Digest|Negotiate)(\s+)[A-Za-z0-9._~+/-]+=*/gi,
    replacement: "$1$2[REDACTED]",
  },
  // `Authorization` / `Proxy-Authorization` headers with non-Bearer/Basic values (preserves trailing URLs)
  {
    pattern:
      /\b((?:proxy-)?authorization)(\s*[:=]\s*)(?!(?:bearer|basic|digest|negotiate)\s+\[REDACTED\])(?:(?!\s+https?:\/\/)[^\r\n])+/gi,
    replacement: "$1$2[REDACTED]",
  },
  // `Cookie` and `Set-Cookie` headers (preserves trailing URLs on single-line logs)
  {
    pattern: /\b((?:set-)?cookie)(\s*[:=]\s*)(?:(?!\s+https?:\/\/)[^\r\n])+/gi,
    replacement: "$1$2[REDACTED]",
  },
  // Custom `x-*-key/token/auth/secret` headers (plain header lines and JSON objects)
  {
    pattern:
      /\b(x-[a-z0-9-]*(?:key|token|auth|secret)[a-z0-9-]*["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:(?!\s+https?:\/\/)[^\s\r\n"',;}])+)/gi,
    replacement: "$1[REDACTED]",
  },
  // Sensitive URL query parameters (preserves non-secret query parameters such as `ok=1`)
  {
    pattern:
      /([?&](?:token|access_token|refresh_token|id_token|api_key|apikey|key|secret|password|passwd|auth|session|sid|jwt|signature|sig|credential)=)[^&#\s"'<>]+/gi,
    replacement: "$1[REDACTED]",
  },
  // Sensitive key=value and JSON credential fields (preserves harmless keys like `approxTokens` or `"token": "ok"`)
  {
    pattern:
      /(?<![A-Za-z0-9_-])((?:(?:access|refresh|id|auth|bearer|session|csrf|api|client|oauth)[_-]token|(?:(?:[a-z0-9]+[_-])?(?:secret|passw(?:or)?d|passphrase|api[_-]?key|private[_-]?key|credential|session[_-]?key|csrf|otp)))["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'&,;}]+)/gi,
    replacement: "$1[REDACTED]",
  },
  // Provider API keys and personal access tokens
  {
    pattern:
      /\b(?:sk[-_]|pk[-_]|gh[a-z]_|github_pat_|glpat-|xox[a-z]-|AKIA|ASIA|AIza)[A-Za-z0-9_-]{8,}\b/g,
    replacement: "[REDACTED_TOKEN]",
  },
  // JSON Web Tokens (2-part or 3-part)
  {
    pattern: /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?/g,
    replacement: "[REDACTED_JWT]",
  },
];

/**
 * Redact PEM private keys, credential headers, URL userinfo, bearer tokens, JWTs, API keys,
 * and sensitive query/JSON fields from diagnostic text while preserving non-secret parameters
 * and harmless JSON metric keys (such as `approxTokens`).
 */
export function scrubSensitiveText(input: string): string {
  let scrubbed = input;
  for (const rule of SECRET_PATTERNS) {
    scrubbed = scrubbed.replace(rule.pattern, rule.replacement);
  }
  return scrubbed;
}
