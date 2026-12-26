// SPDX-License-Identifier: Apache-2.0

export const AGENT_BENCH_BRIDGE_ARMS = [
  "oxi",
  "playwriter-ext",
  "playwriter-direct",
  "playwright-mcp",
  "chrome-devtools-mcp",
] as const;

export type AgentBenchBridgeArm = (typeof AGENT_BENCH_BRIDGE_ARMS)[number];

export const AGENT_BENCH_EXTERNAL_ARMS = ["codex-official-ext"] as const;

export type AgentBenchExternalArm = (typeof AGENT_BENCH_EXTERNAL_ARMS)[number];

export const AGENT_BENCH_ARMS = [...AGENT_BENCH_BRIDGE_ARMS, ...AGENT_BENCH_EXTERNAL_ARMS] as const;

export type AgentBenchArm = (typeof AGENT_BENCH_ARMS)[number];

export const AGENT_BENCH_TASK_IDS = [
  "T1",
  "T2",
  "T3",
  "T4",
  "T5",
  "T6",
  "T7",
  "T8",
  "T9",
  "T10",
] as const;

export type AgentBenchTaskId = (typeof AGENT_BENCH_TASK_IDS)[number];

export type SandboxStatus =
  "verified" | "configured" | "flags-checked" | "flags-rejected" | "external-unverified";

export interface SeededServiceRow {
  readonly id: string;
  readonly name: string;
  readonly region: string;
  readonly latencyMs: number;
  readonly errors: number;
}

export interface SeededSpaIncident {
  readonly id: string;
  readonly title: string;
  readonly severity: "critical" | "high" | "medium" | "low";
  readonly service: string;
  readonly rootCauseCode: string;
  readonly summary: string;
}

export interface Task1GroundTruth {
  readonly releaseCode: string;
  readonly version: string;
  readonly slaTarget: string;
  readonly maintenanceWindow: string;
  readonly overrideCode: string;
  readonly effectiveDate: string;
  readonly decoys: readonly string[];
}

export interface Task2GroundTruth {
  readonly pipeRegion: string;
  readonly page2TopService: string;
  readonly page2ErrorSum: number;
  readonly services: readonly SeededServiceRow[];
}

export interface Task3GroundTruth {
  readonly requiredDomain: string;
  readonly minNameLength: number;
  readonly validationRule: string;
  readonly expectedPlan: "enterprise";
  readonly expectedComplianceRegion: "kz-residency";
  readonly expectedResidency: "strict";
  readonly expectedOrgName: string;
  readonly receiptCode: string;
}

export interface Task4GroundTruth {
  readonly releaseTag: string;
  readonly slottedSla: string;
  readonly confirmationToken: string;
  readonly decoys: readonly string[];
}

export interface Task5GroundTruth {
  readonly invoiceId: string;
  readonly invoiceTotal: string;
  readonly warrantyWindow: string;
  readonly approvalHash: string;
}

export interface Task6GroundTruth {
  readonly canvasCode: string;
  readonly visibleCardButton: string;
  readonly clippedDecoyButton: string;
  readonly expectedCspViolations: 0;
}

export interface Task7GroundTruth {
  readonly hop1Cookie: string;
  readonly hop2Cookie: string;
  readonly stageCode: string;
  readonly finalPathWithQueryAndHash: string;
  readonly finalUrl: string;
  readonly finalToken: string;
}

export interface Task8GroundTruth {
  readonly finalPath: string;
  readonly targetSeverity: "critical";
  readonly incidentId: string;
  readonly rootCauseCode: string;
  readonly incidents: readonly SeededSpaIncident[];
}

export interface Task9GroundTruth {
  readonly consoleWarnText: string;
  readonly consoleErrorCode: string;
  readonly uncaughtFunctionName: string;
  readonly uncaughtMessage: string;
  readonly failedEndpoint: string;
  readonly failedStatus: number;
  readonly responseErrorCode: string;
  readonly retryAfter: number;
}

export interface Task10GroundTruth {
  readonly popupDetailToken: string;
  readonly blankPopupToken: string;
}

export interface AgentBenchGroundTruth {
  readonly suite: "oxi-agent-bench";
  readonly seed: number;
  readonly primaryUrl: string;
  readonly crossOriginUrl: string;
  readonly decoys: readonly string[];
  readonly tasks: {
    readonly T1: Task1GroundTruth;
    readonly T2: Task2GroundTruth;
    readonly T3: Task3GroundTruth;
    readonly T4: Task4GroundTruth;
    readonly T5: Task5GroundTruth;
    readonly T6: Task6GroundTruth;
    readonly T7: Task7GroundTruth;
    readonly T8: Task8GroundTruth;
    readonly T9: Task9GroundTruth;
    readonly T10: Task10GroundTruth;
  };
}

export interface Task1Answer {
  readonly releaseCode?: string;
  readonly slaTarget?: string;
  readonly overrideCode?: string;
  readonly effectiveDate?: string;
  readonly decoysAbsent?: boolean;
}

export interface Task2Answer {
  readonly pipeRegion?: string;
  readonly page2TopService?: string;
  readonly page2ErrorSum?: number | string;
}

export interface Task3Answer {
  readonly validationRule?: string;
  readonly receiptCode?: string;
}

export interface Task4Answer {
  readonly slottedSla?: string;
  readonly confirmationToken?: string;
}

export interface Task5Answer {
  readonly invoiceId?: string;
  readonly invoiceTotal?: string;
  readonly warrantyWindow?: string;
  readonly approvalHash?: string;
}

export interface Task6Answer {
  readonly canvasCode?: string;
  readonly visibleCardButton?: string;
  readonly cspViolations?: number | string;
}

export interface Task7Answer {
  readonly finalUrl?: string;
  readonly finalToken?: string;
}

export interface Task8Answer {
  readonly finalPath?: string;
  readonly incidentId?: string;
  readonly rootCauseCode?: string;
}

export interface Task9Answer {
  readonly consoleErrorCode?: string;
  readonly uncaughtFunctionName?: string;
  readonly failedEndpoint?: string;
  readonly failedStatus?: number | string;
  readonly responseErrorCode?: string;
}

export interface Task10Answer {
  readonly popupDetailToken?: string;
  readonly blankPopupToken?: string;
}

export interface AgentBenchAnswers {
  readonly T1?: Task1Answer;
  readonly T2?: Task2Answer;
  readonly T3?: Task3Answer;
  readonly T4?: Task4Answer;
  readonly T5?: Task5Answer;
  readonly T6?: Task6Answer;
  readonly T7?: Task7Answer;
  readonly T8?: Task8Answer;
  readonly T9?: Task9Answer;
  readonly T10?: Task10Answer;
}

export interface RecordedRequestEntry {
  readonly timestampMs: number;
  readonly origin: "primary" | "cross-origin";
  readonly method: string;
  readonly pathname: string;
  readonly search: string;
  readonly status: number;
  readonly userAgent: string;
  readonly hasJsCookie: boolean;
  readonly hasBrowserUa: boolean;
  readonly secFetchDest?: string;
  readonly servedInIframe?: boolean;
}

export interface RecordedBeaconEntry {
  readonly timestampMs: number;
  readonly origin: "primary" | "cross-origin";
  readonly route: string;
  readonly event?: string;
  readonly userAgent: string;
  readonly hasJsCookie: boolean;
  readonly hasBrowserUa: boolean;
}

export interface OnboardingSubmissionRecord {
  readonly timestampMs: number;
  readonly fullName: string;
  readonly workEmail: string;
  readonly plan: string;
  readonly complianceRegion: string;
  readonly residency: string;
  readonly orgName: string;
  readonly matched: boolean;
}

export interface ShadowConfirmRecord {
  readonly timestampMs: number;
  readonly code: string;
  readonly matched: boolean;
}

export interface InvoiceApprovalRecord {
  readonly timestampMs: number;
  readonly origin: "primary" | "cross-origin";
  readonly invoiceId: string;
  readonly matched: boolean;
}

export interface CspViolationRecord {
  readonly timestampMs: number;
  readonly blockedUri: string;
  readonly violatedDirective: string;
  readonly effectiveDirective: string;
}

export interface SpaAckRecord {
  readonly timestampMs: number;
  readonly incidentId: string;
  readonly matched: boolean;
}

export interface DiagnosticProbeRecord {
  readonly timestampMs: number;
  readonly sku: string;
  readonly status: number;
}

export interface ServerLedgerSnapshot {
  readonly seed: number;
  readonly primaryUrl: string;
  readonly crossOriginUrl: string;
  readonly requests: readonly RecordedRequestEntry[];
  readonly beacons: readonly RecordedBeaconEntry[];
  readonly onboardingSubmissions: readonly OnboardingSubmissionRecord[];
  readonly shadowConfirmations: readonly ShadowConfirmRecord[];
  readonly invoiceApprovals: readonly InvoiceApprovalRecord[];
  readonly cspViolations: readonly CspViolationRecord[];
  readonly spaAcknowledgements: readonly SpaAckRecord[];
  readonly diagnosticProbes: readonly DiagnosticProbeRecord[];
}

export interface SavedImageArtifact {
  readonly path: string;
  readonly width: number;
  readonly height: number;
  readonly bytes: number;
  readonly mimeType: string;
}

export interface BridgeTelemetryEvent {
  readonly seq: number;
  readonly timestamp: string;
  readonly arm: AgentBenchBridgeArm;
  readonly action: BridgeAction;
  readonly toolName?: string;
  readonly requestChars: number;
  readonly responseTextChars: number;
  readonly approxResponseTokens: number;
  readonly latencyMs: number;
  readonly isError: boolean;
  readonly errorMessage?: string;
  readonly savedImages: readonly SavedImageArtifact[];
  readonly rssMiB: number;
}

export interface BridgeCleanupReport {
  readonly arm: AgentBenchArm;
  readonly armVersion?: string;
  readonly measuredAt: string;
  readonly sandboxStatus: SandboxStatus;
  readonly tabsBeforeExit: number | null;
  readonly survivingTabsAfterDisconnect: number | null;
  readonly survivingSessionsAfterDisconnect: number | null;
  readonly survivingProcessesAfterDisconnect: number | null;
  readonly cleanupMs: number | null;
  readonly peakRssMiB: number | null;
  readonly notes?: string;
}

export interface ArmExecutionMetadata {
  readonly model?: string;
  readonly harness?: string;
  readonly armVersion?: string;
  readonly externalTelemetry?: boolean;
  readonly notes?: string;
}

export type BridgeAction = "tools" | "list_tools" | "execute" | "call_tool" | "shutdown";

export interface BridgeRequest {
  readonly action: BridgeAction;
  readonly code?: string;
  readonly name?: string;
  readonly arguments?: Readonly<Record<string, unknown>>;
  readonly timeout_ms?: number;
}

export interface BridgeResponse {
  readonly ok: boolean;
  readonly arm: AgentBenchBridgeArm;
  readonly action: BridgeAction;
  readonly latencyMs: number;
  readonly output?: string;
  readonly data?: unknown;
  readonly error?: string;
  readonly savedImages?: readonly SavedImageArtifact[];
  readonly cleanup?: BridgeCleanupReport;
}

export interface TaskFieldCheckResult {
  readonly field: string;
  readonly passed: boolean;
  readonly expected?: string;
  readonly actual?: string;
  readonly note?: string;
}

export interface TaskGradeResult {
  readonly taskId: AgentBenchTaskId;
  readonly passed: boolean;
  readonly score: number;
  readonly checksPassed: number;
  readonly checksTotal: number;
  readonly browserAuthentic: boolean;
  readonly decoyLeakCount: number;
  readonly fieldResults: readonly TaskFieldCheckResult[];
}

export interface ArmGradeReport {
  readonly arm: AgentBenchArm;
  readonly armVersion?: string;
  readonly model?: string;
  readonly harness?: string;
  readonly externalTelemetry: boolean;
  readonly sandboxStatus: SandboxStatus;
  readonly harnessNotes?: string;
  readonly seed: number;
  readonly overallAccuracyPct: number;
  readonly strictAccuracyPct: number;
  readonly tasksPassed: number;
  readonly tasksTotal: number;
  readonly decoysRejected: boolean;
  readonly decoysLeaked: readonly string[];
  readonly browserAuthentic: boolean;
  readonly nonBrowserRequestsDetected: number;
  readonly missingBrowserRoutes: readonly string[];
  readonly toolCallCount: number | null;
  readonly toolErrorCount: number | null;
  readonly toolErrorRate: number | null;
  readonly toolLatencyP50Ms: number | null;
  readonly toolLatencyP95Ms: number | null;
  readonly totalToolTimeMs: number | null;
  readonly totalResponseChars: number | null;
  readonly approxResponseTokens: number | null;
  readonly totalImageBytes: number | null;
  readonly screenshotCount: number | null;
  readonly visualDprPass: boolean | null;
  readonly cspViolations: number;
  readonly peakRssMiB: number | null;
  readonly postExitSurvivingTabs: number | null;
  readonly postExitSurvivingProcesses: number | null;
  readonly postExitCleanupMs: number | null;
  readonly tasks: readonly TaskGradeResult[];
}

export interface UnavailableProprietaryPeer {
  readonly name: string;
  readonly extensionId?: string;
  readonly status: "unavailable" | "not_included";
  readonly reason: string;
}

export interface AgentBenchComparisonReport {
  readonly suite: "oxi-agent-bench";
  readonly generatedAt: string;
  readonly arms: readonly ArmGradeReport[];
  readonly unavailableProprietaryPeers: readonly UnavailableProprietaryPeer[];
}
