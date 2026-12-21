import type { workflowLaunchSchema } from "./console-gateway-input.js";
import type { ThreadVerifier } from "./thread-verifier.js";
import type { RemoteProviderRelayBroker } from "./remote-provider-relay.js";
import type { AsyncLocalStorage } from "node:async_hooks";
import type { z } from "zod";
import type { AgentSkillDiscoveryOptions, ConsoleRuntime, ConsoleSession, ConsoleSessionConfig, ContainerRunner, ConversationTitleSource, ConsoleTurnOutcome as EngineTurnOutcome, NativeMessage, NativeRuntime, ToolCall, ToolResult } from "@0/engine";
import type { ConsoleExecutionSnapshot, ConsoleJsonValue, ConsoleMessageAuthor, ConsoleMessageInput, ConsoleQueuePauseReason, ConsoleQueuedMessage, ConsoleRuntimeSelection, ConsoleRuntimeSnapshot, ConsoleSessionConfiguration, ConsoleSessionSnapshot, ConsoleTodos, ConsoleTurnOutcome, ConsoleUserAttribution, ConsoleWorker, ConsoleWorkerPolicy, DesktopConsoleAutonomyMode, DesktopConsoleDecision, DesktopConsoleDecisionResponse, DesktopConsoleEvent, DesktopConsoleEventPayload, DesktopConsoleRole, DesktopConsoleSession, DesktopConsoleSessionStatus, DesktopConsoleToolCall, Finding } from "@0/engine/shared";
import type { StoredSession } from "../state/session-store.js";

export class ConsoleGatewayError extends Error {
  constructor(message: string, readonly statusCode: number) { super(message); this.name = "ConsoleGatewayError"; }
}

/** Why a pending decision ended. A timeout and an abort are denies, never allows. */
export type DecisionResolution = "operator" | "timeout" | "aborted" | "policy-auto";
export type ResolvedDecision = DesktopConsoleDecisionResponse & { resolution?: DecisionResolution };

export type ConsoleGatewaySessionFactoryInput = Omit<ConsoleSessionConfig, "db" | "runtime"> & { runtime?: NativeRuntime; scanId: string; role: DesktopConsoleRole; autonomyMode: DesktopConsoleAutonomyMode };
export interface ConsoleWorkflowLifecycleAdapter {
  invoke(sessionId: string, name: string, args: Record<string, unknown>, capabilities?: { allowApply?: boolean }): unknown | Promise<unknown>;
}
export interface ConsoleScheduleLifecycleAdapter {
  invoke(sessionId:string, name:string, args:Record<string,unknown>, context?:{workflowId?:string;activationApproved?:boolean}):unknown|Promise<unknown>;
}
export type QueuedWorkflowRequest = {
  id: string; epoch: number; turnOwner?: string; request: z.infer<typeof workflowLaunchSchema>; abort: AbortController;
  status: "queued" | "awaiting-approval" | "starting" | "launched" | "failed" | "cancelled"; runId?: string; error?: string;
};

export interface ConsoleGatewayOptions {
  /** Test seam: the container runner for verifier skills. Defaults to Docker or podman. */
  verifierRunner?: ContainerRunner;
  /** Local OSS ChatGPT plan registration is unavailable on hosted/team workspaces. */
  allowChatGptPlan?: boolean;
  remoteProviderRelays?: RemoteProviderRelayBroker;
  createSession?: (input: ConsoleGatewaySessionFactoryInput) => ConsoleSession | Promise<ConsoleSession>;
  now?: () => Date;
  createId?: () => string;
  dbPath?: string;
  homeDir?: string;
  projectPath?: string;
  skillDiscoveryOptions?: (workspaceRoot: string) => AgentSkillDiscoveryOptions;
  skillAuthoring?: (author: ConsoleMessageAuthor | undefined, workspaceRoot: string) => NonNullable<ConsoleSessionConfig["skillAuthoring"]>;
}
export type PendingDecision = { modeBasedToolApproval?: boolean; signal?: AbortSignal; decision: DesktopConsoleDecision; resolve: (response: DesktopConsoleDecisionResponse) => void; validate?: (response: DesktopConsoleDecisionResponse) => boolean };
export type ManagedSession = {
  id: string; createdAt: string; updatedAt: string; /** ms of the last real message/turn event; restoring or saving never advances it. */ activityAt: number; role: DesktopConsoleRole;
  workerPolicy?: ConsoleWorkerPolicy;
  /** The selected agent profile's approval row (policy + deadline), if a profile is configured. */
  approval?: { policy: "ask" | "auto" | "deny"; timeoutSeconds: number };
  webSearchEnabled: boolean;
  autonomyRevision?: number; autonomyConfirmedRevision?: number;
  autonomyMode: DesktopConsoleAutonomyMode; title: string; titleSource: ConversationTitleSource; titleInFlight?: boolean; selection: ConsoleRuntimeSelection;
  workflowId?: string;
  skillId?: string;
  /** Built-in skill whose declared verifier gates this thread's "fixed" claims. */
  verifier?: ThreadVerifier;
  /** Hard skill allow-list for this session (Sentinel runs); undefined is unrestricted. */
  skillAllowList?: string[];
  /** Standing session this one was activated from (Sentinel home mission). */
  parentSessionId?: string;
  modelRelayId?: string; requiresModelRelay?: boolean;
  requiredProgramConnectionIdentity?: string | null;
  runtime: ConsoleRuntime | null; info: ConsoleRuntimeSnapshot | null; session: ConsoleSession | null;
  rejectInitialization?: (error: Error) => void;
  initialization: Promise<ConsoleSession> | null; status: DesktopConsoleSessionStatus; sequence: number;
  events: DesktopConsoleEvent[]; listeners: Set<(event: DesktopConsoleEvent) => void>;
  pending: Map<string, PendingDecision>; abort: AbortController | null; turn: Promise<void> | null; turnOwner: string | null;
  resumePending?: boolean;
  /** Set by the idle reaper: the resumed transcript was never written to, so closing must not rewrite it. */
  skipSaveOnClose?: boolean;
  /** Message count right after a resume; the reaper treats an unchanged count as "never written to". */
  resumeBaseline?: number;
  cancellation?: DesktopConsoleSession["cancellation"];
  cancellationTimer?: ReturnType<typeof setTimeout>;
  forceStopBlocked?: string;
  forceStopOperation?: Promise<DesktopConsoleSession>;
  initialMessages: NativeMessage[]; savedId?: string; workers: Map<string, ConsoleWorker>; ownedIds: Set<string>;
  userAttributions: ConsoleUserAttribution[];
  busUnsubscribe: (() => void) | null; messagingHome?: string; queued: ConsoleQueuedMessage[]; automatedQueued?: Set<string>; pauseQueue: boolean; pauseReason?: ConsoleQueuePauseReason; pendingWorkerMessages?: Set<string>; workerAuthors?: Map<string, ConsoleMessageAuthor | undefined>;
  pendingConfiguration?: ConsoleSessionConfiguration; configuration: Promise<void> | null;
  usage: ConsoleSessionSnapshot["usage"]; contextInputTokens?: number;
  costCeilingUsd?: number; costCeilingExceeded?: boolean;
  lastOutcome: ConsoleTurnOutcome | null; /** The last turn made a successful tool call: a silent finish is then completed work, not a missing reply. Unknown after a restore. */ lastTurnSilentWork?: boolean; compaction: ConsoleJsonValue | null;
  objective: string; todos: ConsoleTodos | null; focusedFinding?: Finding; stagedPrompt?: string;
  workflowRequests: Map<string, QueuedWorkflowRequest>; workflowDraining: boolean;
  executionEpoch: number; execution: ConsoleExecutionSnapshot; workspacePath?: string; workspaceError?: { path: string; message: string; at: string };
};

/** What the class-bound modules may touch: state and the gateway members they call, nothing else. */
export interface GatewayHost {
  readonly sessions: Map<string, ManagedSession>;
  readonly deleting: Set<string>;
  readonly options: ConsoleGatewayOptions;
  readonly now: () => Date;
  readonly createId: () => string;
  readonly skillActor: AsyncLocalStorage<ConsoleMessageAuthor | undefined>;
  readonly projectPath: string;
  readonly workflowLifecycle: ConsoleWorkflowLifecycleAdapter | undefined;
  readonly scheduleLifecycle: ConsoleScheduleLifecycleAdapter | undefined;
  lastWorkspacePath: string | undefined;
  applyPendingConfiguration(managed: ManagedSession): Promise<void>;
  approveModeDecisions(managed: ManagedSession): void;
  assertIdle(managed: ManagedSession): void;
  autoTitle(managed: ManagedSession, userText: string, assistantText: string): Promise<void>;
  canApproveModeDecision(managed: ManagedSession, ownerId: string | undefined, signal?: AbortSignal): boolean;
  cancelTurn(managed: ManagedSession): void;
  chargeAuxiliary(managed: ManagedSession, usage: { inputTokens: number; outputTokens: number; cachedInputTokens?: number; cacheWriteTokens?: number } | undefined, model: string | undefined): void;
  clearCancellation(managed: ManagedSession): void;
  configure(id: string, value: unknown): Promise<DesktopConsoleSession>;
  createRecord(value: unknown): DesktopConsoleSession;
  decisionCallbacks(managed: ManagedSession): Pick<ConsoleSessionConfig, "approveTool" | "askOperator">;
  denyDecisions(managed: ManagedSession, ownerId?: string): void;
  drainWorkflowRequest(managed: ManagedSession, request: QueuedWorkflowRequest): Promise<void>;
  emit(managed: ManagedSession, payload: DesktopConsoleEventPayload): void;
  emitSession(managed: ManagedSession): void;
  emitToolResult(managed: ManagedSession, call: ToolCall, result: ToolResult): void;
  emitWorker(managed: ManagedSession, worker: ConsoleWorker, turn?: number, operatorMessage?: ConsoleQueuedMessage): void;
  ensureSession(managed: ManagedSession): Promise<ConsoleSession>;
  generateTitle(managed: ManagedSession, userText: string, assistantText: string): Promise<{ title: string; source: "model" | "fallback" } | undefined>;
  nativeSavedMessages(messages: unknown[]): NativeMessage[];
  outcome(outcome: EngineTurnOutcome): ConsoleTurnOutcome;
  privateTranscript(managed: ManagedSession, id: string): StoredSession;
  processIdleWork(managed: ManagedSession): Promise<void>;
  refreshStatus(managed: ManagedSession): void;
  requestDecision(managed: ManagedSession, input: Omit<DesktopConsoleDecision, "id" | "context" | "ownerId">, ownerId: string, signal?: AbortSignal, validate?: PendingDecision["validate"], modeBasedToolApproval?: boolean, timeoutMs?: number): Promise<ResolvedDecision>;
  require(id: string): ManagedSession;
  requireOpen(id: string): ManagedSession;
  save(managed: ManagedSession): boolean;
  saveTurnStart(managed: ManagedSession, prompt: string): void;
  skillAuthoring(managed: ManagedSession): Exclude<NonNullable<ConsoleSessionConfig["skillAuthoring"]>, Function> | undefined;
  startTurn(managed: ManagedSession, body: string, author?: ConsoleMessageAuthor, attachments?: ConsoleMessageInput["attachments"], options?: { untrusted?: boolean }): Promise<void>;
  stored(id: string): StoredSession;
  subscribeBus(managed: ManagedSession): void;
  summary(managed: ManagedSession): DesktopConsoleSession;
  syncSessionRuntime(managed: ManagedSession, value: Parameters<ConsoleSession["reconfigureRuntime"]>[0]): Promise<void>;
  withCallId(call: ToolCall): DesktopConsoleToolCall;
  worker(id: string, workerId: string): ConsoleWorker;
  workers(id: string): ConsoleWorker[];
  workflowAuthoring(managed: ManagedSession): NonNullable<ConsoleSessionConfig["workflowAuthoring"]>;
  workflowCallbacks(managed: ManagedSession): NonNullable<ConsoleSessionConfig["workflowLifecycle"]>;
  workflowRequestView(request: QueuedWorkflowRequest): ReturnType<typeof import("./console-gateway-workflows.js").workflowRequestView>;
}
