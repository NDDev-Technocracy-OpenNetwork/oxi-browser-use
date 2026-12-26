// Native Messaging envelope shared with crates/oxi-browser-use/src/wire.rs. Chrome frames the
// messages; host messages above 500 KiB arrive as base64 `part` slices.

import type {
  AuthorizedLoginReport,
  OwnerTabAuditEntry,
  RoutineConsentGrant,
  TelemetryMode,
} from "./contract.generated.ts";
import { DEFAULT_LOGIN_TIMEOUT_MS, MAX_ALLOWED_AUTH_ORIGINS } from "./contract.generated.ts";

export type JsonObject = Record<string, unknown>;

/** Largest reassembled host message, equal to the host's own frame limit. */
export const MAX_MESSAGE_BYTES = 32 * 1024 * 1024;
const MAX_PARTS = 128;
const MAX_OPEN_MESSAGES = 4;
const PART_TTL_MS = 30_000;

export interface TabInfo {
  tab_id: number;
  target_id: string;
  opener_target_id?: string;
  url: string;
  title: string;
}

export interface WireError {
  code: string;
  message: string;
}

export interface OwnerReviewGroup {
  group_id: string;
  tab_count: number;
}

export interface CleanupReportMessage {
  type: "cleanup_report";
  session_id: string;
  generation: string;
  reclaim_digest: string;
  closed_tabs: number[];
  surviving_tabs: number[];
  owner_review_groups: OwnerReviewGroup[];
}

export type ExtensionMessage =
  | {
      type: "hello";
      protocol_version: number;
      extension_version: string;
      install_id: string;
      browser_channel: string;
      profile_key: string;
      capabilities: string[];
      active_session_ids: string[];
    }
  | {
      type: "session_opened";
      session_id: string;
      group_id?: number;
      tabs?: TabInfo[];
      error?: WireError;
    }
  | {
      type: "tab_event";
      session_id: string;
      event: "created" | "updated" | "removed";
      tab: TabInfo;
    }
  | {
      type: "cdp_event";
      session_id: string;
      tab_id: number;
      cdp_session_id?: string;
      method: string;
      params: JsonObject;
    }
  | {
      type: "cdp_response";
      id: number;
      session_id: string;
      cdp_session_id?: string;
      result?: JsonObject;
      error?: WireError;
    }
  | CleanupReportMessage
  | {
      type: "handoff_state";
      session_id: string;
      tab_id: number;
      state: "granted" | "revoked" | "user_done";
    }
  | { type: "update_status"; state: "pending" | "ready"; version: string }
  | { type: "settings_update"; telemetry_mode: TelemetryMode }
  | { type: "pong"; ts_ms: number }
  | {
      type: "owner_tab_attached";
      lease_id: string;
      session_id: string;
      tab?: TabInfo;
      allowed_origin?: string;
      granted_at_unix_ms?: number;
      expires_at_unix_ms?: number;
      error?: WireError;
    }
  | {
      type: "owner_tab_detached";
      lease_id: string;
      session_id: string;
      tab_id: number;
      tab_preserved?: boolean;
      reason?: string;
      error?: WireError;
    }
  | {
      type: "owner_tab_audit_result";
      request_id: string;
      entries: OwnerTabAuditEntry[];
    }
  | {
      type: "session_login_result";
      request_id: string;
      session_id: string;
      report?: AuthorizedLoginReport;
      error?: WireError;
    };

export interface LoginCredential {
  readonly matchedOrigin: string;
  readonly username: string | undefined;
  readonly password: string;
  readonly credentialId: string | undefined;
}

export interface SessionLoginRequest {
  readonly requestId: string;
  readonly proof: OwnershipProof;
  readonly allowedOrigin: string;
  readonly allowedAuthOrigins: readonly string[];
  readonly loginUrl: string;
  readonly authenticatedUrlPrefix: string;
  readonly tabId: number | undefined;
  readonly accountHint: string | undefined;
  readonly purpose: string;
  readonly allowedRoutineConsents: RoutineConsentGrant[];
  readonly timeoutMs: number;
  credential?: LoginCredential | undefined;
}

export interface OwnerTabAttachRequest {
  readonly leaseId: string;
  readonly proof: OwnershipProof;
  readonly taskId: string;
  readonly agentId: string;
  readonly allowedOrigin: string;
  readonly urlPrefix: string | undefined;
  readonly tabId: number | undefined;
  readonly purpose: string;
  readonly leaseTtlSecs: number;
}

export interface OwnerTabDetachRequest {
  readonly leaseId: string;
  readonly proof: OwnershipProof;
  readonly reason: string;
}

export interface HostPolicy {
  enabled: boolean;
  telemetryMode: TelemetryMode;
  protectedDomains: string[];
}

export interface OwnershipProof {
  sessionId: string;
  generation: string;
  reclaimDigest: string;
}

export interface CdpCommand {
  id: number;
  sessionId: string;
  tabId: number | null;
  cdpSessionId: string | undefined;
  method: string;
  params: JsonObject;
}

const CLOSE_REASONS = ["normal", "cancel", "crash", "idle", "revoke"] as const;

export type CloseReason = (typeof CLOSE_REASONS)[number];

export type HostMessage =
  | {
      type: "hello_ack";
      protocolVersion: number;
      policy: HostPolicy;
      /** Explicitly reconciled orphan session IDs, or `undefined` when omitted by a legacy host. */
      reconcileOrphanSessions: string[] | undefined;
    }
  | { type: "policy_update"; policy: HostPolicy }
  | {
      type: "session_open";
      proof: OwnershipProof;
      explicitHandoff: boolean;
      groupTitle: string;
      groupColor: string;
    }
  | {
      type: "session_close";
      proof: OwnershipProof;
      /** Unset when the host gave none, or one that this version does not know. */
      reason: CloseReason | undefined;
      keepTabs: boolean;
    }
  | { type: "reclaim_verify"; proof: OwnershipProof }
  | { type: "cdp_command"; command: CdpCommand }
  | { type: "handoff_request"; sessionId: string; tabId: number; message: string }
  | { type: "ping"; tsMs: number }
  | { type: "owner_tab_attach"; request: OwnerTabAttachRequest }
  | { type: "owner_tab_detach"; request: OwnerTabDetachRequest }
  | { type: "owner_tab_audit_query"; requestId: string; limit: number | undefined }
  | { type: "session_login"; request: SessionLoginRequest };

/** Failure with a stable code that is safe to report to the host. */
export class ExtensionError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ExtensionError";
    this.code = code;
  }

  static from(error: unknown): ExtensionError {
    if (error instanceof ExtensionError) {
      return error;
    }
    return new ExtensionError("browser_error", describeError(error));
  }

  toWire(): WireError {
    return { code: this.code, message: this.message };
  }
}

export function describeError(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isTelemetryMode(value: unknown): value is TelemetryMode {
  return value === "off" || value === "standard" || value === "full";
}

export function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry) => typeof entry === "string") : [];
}

function malformed(field: string): ExtensionError {
  return new ExtensionError("invalid_message", `host message has an invalid ${field}`);
}

function text(message: JsonObject, field: string): string {
  const value = message[field];
  if (typeof value !== "string") {
    throw malformed(field);
  }
  return value;
}

function integer(message: JsonObject, field: string): number {
  const value = message[field];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw malformed(field);
  }
  return value;
}

function policy(message: JsonObject): HostPolicy {
  if (!isTelemetryMode(message.telemetry_mode) || !Array.isArray(message.protected_domains)) {
    throw malformed("policy");
  }
  return {
    enabled: message.enabled === true,
    telemetryMode: message.telemetry_mode,
    protectedDomains: stringList(message.protected_domains),
  };
}

function proof(message: JsonObject): OwnershipProof {
  return {
    sessionId: text(message, "session_id"),
    generation: text(message, "generation"),
    reclaimDigest: text(message, "reclaim_digest"),
  };
}

/** Validate a host message. Unknown types return `undefined` for forward compatibility. */
export function parseHostMessage(raw: unknown): HostMessage | undefined {
  if (!isObject(raw)) {
    throw malformed("envelope");
  }
  switch (raw.type) {
    case "hello_ack": {
      const rawReconcile = raw.reconcile_orphan_sessions;
      let reconcileOrphanSessions: string[] | undefined;
      if (rawReconcile !== undefined && rawReconcile !== null) {
        if (
          !Array.isArray(rawReconcile) ||
          !rawReconcile.every((entry) => typeof entry === "string")
        ) {
          throw malformed("reconcile_orphan_sessions");
        }
        reconcileOrphanSessions = [...rawReconcile];
      }
      return {
        type: "hello_ack",
        protocolVersion: integer(raw, "protocol_version"),
        policy: policy(raw),
        reconcileOrphanSessions,
      };
    }
    case "policy_update":
      return { type: "policy_update", policy: policy(raw) };
    case "session_open": {
      const mode = raw.ownership_mode;
      if (mode !== "isolated_group" && mode !== "explicit_handoff") {
        throw malformed("ownership_mode");
      }
      return {
        type: "session_open",
        proof: proof(raw),
        explicitHandoff: mode === "explicit_handoff",
        groupTitle: text(raw, "group_title"),
        groupColor: text(raw, "group_color"),
      };
    }
    case "session_close":
      return {
        type: "session_close",
        proof: proof(raw),
        reason: CLOSE_REASONS.find((reason) => reason === raw.reason),
        keepTabs: raw.keep_tabs === true,
      };
    case "reclaim_verify":
      return { type: "reclaim_verify", proof: proof(raw) };
    case "cdp_command": {
      const cdpSessionId = raw.cdp_session_id;
      return {
        type: "cdp_command",
        command: {
          id: integer(raw, "id"),
          sessionId: text(raw, "session_id"),
          tabId: raw.tab_id === null ? null : integer(raw, "tab_id"),
          cdpSessionId: typeof cdpSessionId === "string" ? cdpSessionId : undefined,
          method: text(raw, "method"),
          params: isObject(raw.params) ? raw.params : {},
        },
      };
    }
    case "handoff_request":
      return {
        type: "handoff_request",
        sessionId: text(raw, "session_id"),
        tabId: integer(raw, "tab_id"),
        message: text(raw, "message"),
      };
    case "ping":
      return { type: "ping", tsMs: integer(raw, "ts_ms") };
    case "owner_tab_attach": {
      const urlPrefix = raw.url_prefix;
      if (urlPrefix !== undefined && urlPrefix !== null && typeof urlPrefix !== "string") {
        throw malformed("url_prefix");
      }
      const tabId = raw.tab_id;
      if (
        tabId !== undefined &&
        tabId !== null &&
        (typeof tabId !== "number" || !Number.isSafeInteger(tabId) || tabId <= 0)
      ) {
        throw malformed("tab_id");
      }
      return {
        type: "owner_tab_attach",
        request: {
          leaseId: text(raw, "lease_id"),
          proof: proof(raw),
          taskId: text(raw, "task_id"),
          agentId: text(raw, "agent_id"),
          allowedOrigin: text(raw, "allowed_origin"),
          urlPrefix: typeof urlPrefix === "string" ? urlPrefix : undefined,
          tabId: typeof tabId === "number" ? tabId : undefined,
          purpose: text(raw, "purpose"),
          leaseTtlSecs: integer(raw, "lease_ttl_secs"),
        },
      };
    }
    case "owner_tab_detach":
      return {
        type: "owner_tab_detach",
        request: {
          leaseId: text(raw, "lease_id"),
          proof: proof(raw),
          reason: typeof raw.reason === "string" && raw.reason !== "" ? raw.reason : "normal",
        },
      };
    case "owner_tab_audit_query": {
      const limit = raw.limit;
      if (
        limit !== undefined &&
        limit !== null &&
        (typeof limit !== "number" || !Number.isSafeInteger(limit) || limit < 0)
      ) {
        throw malformed("limit");
      }
      return {
        type: "owner_tab_audit_query",
        requestId: text(raw, "request_id"),
        limit: typeof limit === "number" ? limit : undefined,
      };
    }
    case "session_login": {
      const tabId = raw.tab_id;
      if (
        tabId !== undefined &&
        tabId !== null &&
        (typeof tabId !== "number" || !Number.isSafeInteger(tabId) || tabId <= 0)
      ) {
        throw malformed("tab_id");
      }
      const accountHint = raw.account_hint;
      if (accountHint !== undefined && accountHint !== null && typeof accountHint !== "string") {
        throw malformed("account_hint");
      }
      const rawAuthOrigins = raw.allowed_auth_origins;
      const allowedAuthOrigins: string[] = [];
      if (rawAuthOrigins !== undefined && rawAuthOrigins !== null) {
        if (
          !Array.isArray(rawAuthOrigins) ||
          rawAuthOrigins.length > MAX_ALLOWED_AUTH_ORIGINS ||
          !rawAuthOrigins.every((entry) => typeof entry === "string")
        ) {
          throw malformed("allowed_auth_origins");
        }
        allowedAuthOrigins.push(...rawAuthOrigins);
      }
      const rawGrants = raw.allowed_routine_consents;
      const allowedRoutineConsents: RoutineConsentGrant[] = [];
      if (rawGrants !== undefined && rawGrants !== null) {
        if (!Array.isArray(rawGrants)) {
          throw malformed("allowed_routine_consents");
        }
        for (const item of rawGrants) {
          if (!isObject(item)) {
            throw malformed("allowed_routine_consents");
          }
          const decision = item.decision;
          if (decision !== "allow" && decision !== "dismiss") {
            throw malformed("allowed_routine_consents.decision");
          }
          allowedRoutineConsents.push({
            origin: text(item, "origin"),
            scope: text(item, "scope"),
            expected_prompt_text: text(item, "expected_prompt_text"),
            button_label: text(item, "button_label"),
            decision,
          });
        }
      }
      const timeoutMs =
        raw.timeout_ms === undefined || raw.timeout_ms === null
          ? DEFAULT_LOGIN_TIMEOUT_MS
          : integer(raw, "timeout_ms");
      let credential: LoginCredential | undefined;
      if (raw.credential !== undefined && raw.credential !== null) {
        if (!isObject(raw.credential)) {
          throw malformed("credential");
        }
        const matchedOrigin = text(raw.credential, "matched_origin");
        const password = text(raw.credential, "password");
        if (password.length === 0) {
          throw malformed("credential.password");
        }
        const rawUsername = raw.credential.username;
        if (rawUsername !== undefined && rawUsername !== null && typeof rawUsername !== "string") {
          throw malformed("credential.username");
        }
        const rawCredentialId = raw.credential.credential_id;
        if (
          rawCredentialId !== undefined &&
          rawCredentialId !== null &&
          typeof rawCredentialId !== "string"
        ) {
          throw malformed("credential.credential_id");
        }
        if (
          typeof rawCredentialId === "string" &&
          rawCredentialId !== "" &&
          !/^[A-Za-z0-9._:-]{1,64}$/.test(rawCredentialId)
        ) {
          throw malformed("credential.credential_id");
        }
        const trimmedUser = typeof rawUsername === "string" ? rawUsername.trim() : "";
        credential = {
          matchedOrigin,
          username: trimmedUser.length > 0 ? trimmedUser : undefined,
          password,
          credentialId:
            typeof rawCredentialId === "string" && rawCredentialId !== ""
              ? rawCredentialId
              : undefined,
        };
      }
      return {
        type: "session_login",
        request: {
          requestId: text(raw, "request_id"),
          proof: proof(raw),
          allowedOrigin: text(raw, "allowed_origin"),
          allowedAuthOrigins,
          loginUrl: text(raw, "login_url"),
          authenticatedUrlPrefix: text(raw, "authenticated_url_prefix"),
          tabId: typeof tabId === "number" ? tabId : undefined,
          accountHint: typeof accountHint === "string" ? accountHint : undefined,
          purpose: text(raw, "purpose"),
          allowedRoutineConsents,
          timeoutMs,
          ...(credential === undefined ? {} : { credential }),
        },
      };
    }
    default:
      return undefined;
  }
}

interface Uint8ArrayConstructorWithBase64 {
  readonly fromBase64?: (
    input: string,
    options?: {
      readonly alphabet?: "base64" | "base64url";
      readonly lastChunkHandling?: "loose" | "strict" | "stop-before-partial";
    },
  ) => Uint8Array;
}

const STRICT_BASE64_OPTIONS = {
  alphabet: "base64",
  lastChunkHandling: "strict",
} as const;

const nativeFromBase64 = (Uint8Array as unknown as Uint8ArrayConstructorWithBase64).fromBase64;

function isAsciiWhitespace(code: number): boolean {
  return code === 0x09 || code === 0x0a || code === 0x0c || code === 0x0d || code === 0x20;
}

function base64CharValue(code: number): number {
  if (code >= 0x41 && code <= 0x5a) {
    return code - 0x41;
  }
  if (code >= 0x61 && code <= 0x7a) {
    return code - 0x61 + 26;
  }
  if (code >= 0x30 && code <= 0x39) {
    return code - 0x30 + 52;
  }
  if (code === 0x2b) {
    return 62;
  }
  if (code === 0x2f) {
    return 63;
  }
  return -1;
}

function previousNonWhitespace(data: string, beforeIndex: number): number {
  let idx = beforeIndex - 1;
  while (idx >= 0 && isAsciiWhitespace(data.charCodeAt(idx))) {
    idx -= 1;
  }
  return idx;
}

/**
 * Fallback base64 decoder using `atob` and a preallocated `Uint8Array` loop (zero per-character
 * closures), enforcing strict RFC 4648 padding and zeroed trailing bits to match
 * `Uint8Array.fromBase64` with `lastChunkHandling: "strict"`.
 */
export function decodeBase64Atob(data: string): Uint8Array {
  const binary = atob(data);
  const remainder = binary.length % 3;
  if (remainder === 1) {
    const pad2 = previousNonWhitespace(data, data.length);
    const pad1 = previousNonWhitespace(data, pad2);
    const lastData = previousNonWhitespace(data, pad1);
    if (
      pad2 < 0 ||
      pad1 < 0 ||
      lastData < 0 ||
      data.charCodeAt(pad2) !== 0x3d ||
      data.charCodeAt(pad1) !== 0x3d
    ) {
      throw new SyntaxError("base64 input is missing strict padding");
    }
    const sextet = base64CharValue(data.charCodeAt(lastData));
    if (sextet < 0 || (sextet & 0x0f) !== 0) {
      throw new SyntaxError("base64 input has non-zero trailing bits");
    }
  } else if (remainder === 2) {
    const pad1 = previousNonWhitespace(data, data.length);
    const lastData = previousNonWhitespace(data, pad1);
    if (pad1 < 0 || lastData < 0 || data.charCodeAt(pad1) !== 0x3d) {
      throw new SyntaxError("base64 input is missing strict padding");
    }
    const sextet = base64CharValue(data.charCodeAt(lastData));
    if (sextet < 0 || (sextet & 0x03) !== 0) {
      throw new SyntaxError("base64 input has non-zero trailing bits");
    }
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Decode standard RFC 4648 padded base64 into bytes using native `Uint8Array.fromBase64`
 * (`lastChunkHandling: "strict"`) when available, falling back to a zero-closure `atob` loop.
 */
export function decodeBase64(data: string): Uint8Array {
  if (nativeFromBase64 !== undefined) {
    return nativeFromBase64.call(Uint8Array, data, STRICT_BASE64_OPTIONS);
  }
  return decodeBase64Atob(data);
}

interface OpenMessage {
  readonly chunks: (Uint8Array | undefined)[];
  readonly startedAt: number;
  received: number;
  bytes: number;
}

/** Reassembles `part` slices into the original message, with bounds on count, size, and age. */
export class PartAssembler {
  private readonly open = new Map<string, OpenMessage>();
  private readonly now: () => number;
  private readonly decodeBase64Fn: (data: string) => Uint8Array;

  constructor(
    now: () => number = Date.now,
    decodeBase64Fn: (data: string) => Uint8Array = decodeBase64,
  ) {
    this.now = now;
    this.decodeBase64Fn = decodeBase64Fn;
  }

  /** Returns the complete message, or `undefined` while slices are still missing. */
  accept(part: JsonObject): unknown {
    const id = text(part, "id");
    const index = integer(part, "index");
    const total = integer(part, "total");
    const data = text(part, "data");
    this.dropExpired();
    if (total === 0 || total > MAX_PARTS || index >= total) {
      throw this.reject(id, "index or total");
    }
    let message = this.open.get(id);
    if (message === undefined) {
      if (this.open.size >= MAX_OPEN_MESSAGES) {
        throw this.reject(id, "number of open messages");
      }
      message = {
        chunks: Array.from({ length: total }, () => undefined),
        startedAt: this.now(),
        received: 0,
        bytes: 0,
      };
      this.open.set(id, message);
    }
    if (message.chunks.length !== total || message.chunks[index] !== undefined) {
      throw this.reject(id, "sequence");
    }
    const chunk = this.decode(id, data);
    message.bytes += chunk.length;
    if (message.bytes > MAX_MESSAGE_BYTES) {
      throw this.reject(id, "size");
    }
    message.chunks[index] = chunk;
    message.received += 1;
    if (message.received < total) {
      return undefined;
    }
    this.open.delete(id);
    const bytes = new Uint8Array(message.bytes);
    let offset = 0;
    for (const piece of message.chunks) {
      if (piece !== undefined) {
        bytes.set(piece, offset);
        offset += piece.length;
      }
    }
    try {
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      throw malformed("part payload");
    }
  }

  clear(): void {
    this.open.clear();
  }

  private decode(id: string, data: string): Uint8Array {
    try {
      return this.decodeBase64Fn(data);
    } catch {
      throw this.reject(id, "base64 data");
    }
  }

  private reject(id: string, field: string): ExtensionError {
    this.open.delete(id);
    return malformed(`part ${field}`);
  }

  private dropExpired(): void {
    for (const [id, message] of this.open) {
      if (this.now() - message.startedAt > PART_TTL_MS) {
        this.open.delete(id);
      }
    }
  }
}
