import { ConsoleGatewayError, type ConsoleGatewayOptions, type ConsoleGatewaySessionFactoryInput, type ConsoleScheduleLifecycleAdapter, type ConsoleWorkflowLifecycleAdapter, type GatewayHost, type ManagedSession, type PendingDecision, type QueuedWorkflowRequest, type ResolvedDecision } from "./console-gateway-types.js";
import { ACTIVE_WORKERS, ACTIVITY_EVENTS, CONSOLE_CANCELLATION_TIMEOUT_MS, MAX_EVENTS, MAX_MESSAGE_LENGTH, MAX_OPERATOR_TEXT_LENGTH, MAX_QUEUED_MESSAGES, MAX_TARGET_LENGTH, allowedKeys, attributedMessages, errorMessage, json, messageInput, mode, object, publicExport, role, runtimeSelection, serverAuthorSchema, text, workerPolicy } from "./console-gateway-input.js";
import { resolveThreadVerifier, type ThreadVerifier } from "./thread-verifier.js";
import type { ChatSearchResult } from "./chat-search.js";
import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { SecurityWorkflowStore } from "@0/engine/storage";
import { rmSync } from "node:fs";
import { protectedFolderName } from "./workspace-access.js";
import { blockedAtThreadStart, folderChecks } from "./workspace-folder-check.js";
import { isUsableWorkspace } from "./workspace-input.js";
import { clampOutboundBody, features, inferTitleSource, sendOperatorMessage, type ConsoleSession, type ConsoleSessionConfig, type ConsoleTurnOutcome as EngineTurnOutcome, type NativeMessage, type ToolCall, type ToolResult } from "@0/engine";
import { DEFAULT_AUTONOMY_MODE, DESKTOP_CONSOLE_SCHEMA_VERSION, turnEndingKind, type ConsoleEventsPage, type ConsoleMessageAuthor, type ConsoleMessageInput, type ConsolePublicExport, type ConsolePublicMessage, type ConsoleQueuedMessage, type ConsoleSavedSession, type ConsoleSessionSnapshot, type ConsoleTurnOutcome, type ConsoleWorker, type DesktopConsoleDecision, type DesktopConsoleDecisionResponse, type DesktopConsoleEvent, type DesktopConsoleEventPayload, type DesktopConsoleSession, type DesktopConsoleToolCall, type Finding } from "@0/engine/shared";
import { consoleExecutionProfile } from "../console-execution.js";
import { buildFindingChatPrompt, loadFindingFocus, resolveFindingChatIntent } from "../finding-focus.js";
import { getSettings } from "../state/settings-store.js";
import { pageMessages, summarizeConsoleWorker, type MessagesPage, type SnapshotWindowOptions, type WindowedConsoleSnapshot } from "./console-snapshot-window.js";
import { createSessionSnapshot, deleteSession, isValidSessionId, listSessions, listSessionsAsync, loadSession, setSessionArchived, type StoredSession } from "../state/session-store.js";
import { describeWebConsoleRuntime } from "./operator-services.js";
import { applyPendingConfiguration, configure, reloadConnection } from "./console-gateway-configuration.js";
import { approveModeDecisions, canApproveModeDecision, decisionCallbacks, denyDecisions, requestDecision, resolveDecision } from "./console-gateway-decisions.js";
import { exportWorker, nativeSavedMessages, privateTranscript, resume, save, search } from "./console-gateway-saved.js";
import { ensureSession, skillAuthoring, subscribeBus, workflowAuthoring } from "./console-gateway-session.js";
import { autoTitle, cancelTurn, chargeAuxiliary, clearCancellation, consoleTurnOutcome, forceStop, generateTitle, regenerateTitle, saveTurnStart, startTurn, syncSessionRuntime } from "./console-gateway-turns.js";
import { drainWorkflowRequest, processIdleWork, workflowCallbacks, workflowRequestView } from "./console-gateway-workflows.js";

export { ConsoleGatewayError, CONSOLE_CANCELLATION_TIMEOUT_MS };
export type { ConsoleGatewayOptions, ConsoleGatewaySessionFactoryInput };

export class ConsoleGateway {
  readonly #sessions = new Map<string, ManagedSession>();
  /** Saved ids being deleted: a late resume must not revive them mid-delete. */
  readonly #deleting = new Set<string>();
  readonly #now: () => Date;
  readonly #createId: () => string;
  readonly #options: ConsoleGatewayOptions;
  readonly #skillActor = new AsyncLocalStorage<ConsoleMessageAuthor | undefined>();
  #workflowLifecycle?: ConsoleWorkflowLifecycleAdapter;
  #scheduleLifecycle?: ConsoleScheduleLifecycleAdapter;
  readonly #callIds = new WeakMap<object, string>();
  readonly #host: GatewayHost;
  constructor(options: ConsoleGatewayOptions = {}) { this.#options = options; this.#now = options.now ?? (() => new Date()); this.#createId = options.createId ?? randomUUID; this.#host = this.#createHost(); }

  attachScheduleLifecycle(adapter: ConsoleScheduleLifecycleAdapter): void {
    if (this.#scheduleLifecycle) throw new ConsoleGatewayError("Schedule lifecycle is already attached.",409);
    this.#scheduleLifecycle=adapter;
  }
  attachWorkflowLifecycle(adapter: ConsoleWorkflowLifecycleAdapter): void {
    if (this.#workflowLifecycle) throw new ConsoleGatewayError("Automation lifecycle is already attached.", 409);
    this.#workflowLifecycle = adapter;
  }
  #lastWorkspacePath: string | undefined;
  list(): DesktopConsoleSession[] { return [...this.#sessions.values()].map((managed) => this.#summary(managed)).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)); }
  /** Threads with a turn, a start-up or background agents in progress. */
  activeThreadCount(): number {
    let count = 0;
    for (const managed of this.#sessions.values()) {
      if (managed.turn || managed.initialization || managed.workflowDraining) { count += 1; continue; }
      for (const worker of managed.workers.values()) if (worker.status === "queued" || worker.status === "running") { count += 1; break; }
    }
    return count;
  }
  hasActiveTurns(): boolean { return this.activeThreadCount() > 0; }
  create(value: unknown = {}): DesktopConsoleSession {
    const created = this.#createRecord(value);
    this.#save(this.#require(created.id));
    return created;
  }
  #createRecord(value: unknown): DesktopConsoleSession {
    const raw = object(value, "Session"); allowedKeys(raw, ["role", "autonomyMode", "title", "runtime", "findingId", "findingIntent", "modelSource", "workflowId", "skillId", "webSearchEnabled", "workerPolicy", "skillAllowList", "parentSessionId", "costCeilingUsd", "verifySkill"]);
    const id = this.#createId();
    if (!isValidSessionId(id) || this.#sessions.has(id)) throw new ConsoleGatewayError("Generated thread ID is invalid or already in use.", 500);
    const now = this.#now().toISOString();
    let focusedFinding: Finding | undefined;
    let stagedPrompt: string | undefined;
    if (raw.findingId !== undefined) {
      try {
        const focus = loadFindingFocus(text(raw.findingId, "Finding ID", 256), { dbPath: this.#options.dbPath });
        const intent = resolveFindingChatIntent(raw.findingIntent === undefined ? undefined : text(raw.findingIntent, "Finding intent", 32));
        focusedFinding = focus.finding;
        stagedPrompt = buildFindingChatPrompt(focus, intent);
      } catch (error) { throw new ConsoleGatewayError(errorMessage(error), 400); }
    } else if (raw.findingIntent !== undefined) throw new ConsoleGatewayError("Finding intent requires a finding ID.", 400);
    let workflowId: string | undefined;
    if (raw.workflowId !== undefined) {
      workflowId = text(raw.workflowId, "Workflow ID", 128);
      if (!/^[A-Za-z0-9_-]+$/.test(workflowId)) throw new ConsoleGatewayError("Invalid automation ID.", 400);
      const store = new SecurityWorkflowStore(this.#options.dbPath);
      try { if (!store.get(workflowId)) throw new ConsoleGatewayError("Automation definition was not found.", 404); }
      finally { store.close(); }
    }
    let skillId: string | undefined;
    if (raw.skillId !== undefined) {
      if (workflowId) throw new ConsoleGatewayError("Choose either an automation or skill editor.", 400);
      skillId = text(raw.skillId, "Skill ID", 384);
      if (/[\u0000-\u001f\u007f]/.test(skillId) || /(^|\/)\.\.?($|\/)/.test(skillId)) throw new ConsoleGatewayError("Invalid skill ID.", 400);
      const candidate = this.#options.skillAuthoring?.(this.#skillActor.getStore(), this.#projectPath ?? process.cwd());
      const adapter = typeof candidate === "function" ? candidate() : candidate;
      if (!adapter) throw new ConsoleGatewayError("Skill editing is unavailable on this engine.", 409);
      try {
        const current = adapter.read(skillId);
        if (current instanceof Promise) throw new Error("Skill editor validation must use engine storage.");
        if (!current || typeof current !== "object" || (current as { id?: string }).id !== skillId) throw new Error("Skill was not found.");
      } catch (cause) { throw new ConsoleGatewayError(errorMessage(cause), 404); }
    }
    let skillAllowList: string[] | undefined;
    if (raw.skillAllowList !== undefined) {
      const parsed = z.array(z.string().min(1).max(384).regex(/^[A-Za-z0-9_.:/-]+$/).refine(value => !value.split("/").some(part => part === "." || part === ".."))).max(64).safeParse(raw.skillAllowList);
      if (!parsed.success) throw new ConsoleGatewayError("Skill allow-list must be up to 64 valid skill IDs.", 400);
      skillAllowList = [...new Set(parsed.data)];
    }
    let parentSessionId: string | undefined;
    if (raw.parentSessionId !== undefined) {
      parentSessionId = text(raw.parentSessionId, "Parent session ID", 128);
      if (!isValidSessionId(parentSessionId) || !this.#sessions.has(parentSessionId)) throw new ConsoleGatewayError("Parent thread was not found.", 404);
    }
    let verifier: ThreadVerifier | undefined;
    if (raw.verifySkill !== undefined) {
      try { verifier = resolveThreadVerifier(text(raw.verifySkill, "Skill ID", 128)); }
      catch (error) { throw new ConsoleGatewayError(errorMessage(error), 400); }
    }
    const managed: ManagedSession = {
      ...(verifier ? { verifier } : {}),
      ...(workflowId ? { workflowId } : {}),
      ...(skillAllowList ? { skillAllowList } : {}),
      ...(parentSessionId ? { parentSessionId } : {}),
      ...(skillId ? { skillId } : {}),
      id, createdAt: now, updatedAt: now, activityAt: Date.parse(now),
      webSearchEnabled: raw.webSearchEnabled === undefined ? features.webSearch : z.boolean().parse(raw.webSearchEnabled),
      role: raw.role === undefined ? "audit" : role(raw.role), autonomyMode: raw.autonomyMode === undefined ? DEFAULT_AUTONOMY_MODE : mode(raw.autonomyMode),
      title: raw.title === undefined ? "New chat" : text(raw.title, "Title", 200),
      titleSource: raw.title === undefined ? "default" : inferTitleSource(text(raw.title, "Title", 200)),
      workerPolicy: raw.workerPolicy === undefined ? undefined : workerPolicy(raw.workerPolicy),
      selection: raw.runtime === undefined ? {} : runtimeSelection(raw.runtime),
      runtime: null, info: null, session: null, initialization: null, status: "ready", sequence: 0, events: [], listeners: new Set(), pending: new Map(),
      abort: null, turn: null, turnOwner: null, initialMessages: [], userAttributions: [], workers: new Map(), ownedIds: new Set([id]), busUnsubscribe: null,
      queued: [], pauseQueue: false, configuration: null, usage: { inputTokens: 0, outputTokens: 0, costUnavailable: true }, lastOutcome: null, compaction: null, objective: "", todos: null,
      workflowRequests: new Map(), workflowDraining: false,
      executionEpoch: 0, execution: { backend: consoleExecutionProfile(this.#options.homeDir), status: "pending", workspacePath: this.#projectPath },
      ...(raw.costCeilingUsd !== undefined ? { costCeilingUsd: z.number().positive().max(1000).parse(raw.costCeilingUsd) } : {}),
      ...(focusedFinding ? { focusedFinding } : {}), ...(stagedPrompt ? { stagedPrompt } : {}),
    };
    if (raw.modelSource !== undefined) {
      if (managed.selection.cyberAccessProgram != null) throw new ConsoleGatewayError("Cyber access programs require a direct canonical OpenAI or ChatGPT connection.", 400);
      const source = z.object({ kind: z.literal("local"), grantId: z.string().uuid() }).strict().parse(raw.modelSource);
      if (!this.#options.remoteProviderRelays) throw new ConsoleGatewayError("This engine does not support a local model relay.", 409);
      managed.modelRelayId = source.grantId; managed.requiresModelRelay = true;
      managed.runtime = this.#options.remoteProviderRelays.runtime(source.grantId, managed.id, managed.selection);
      if (managed.selection.reasoningEffort) managed.runtime.setReasoningEffort(managed.selection.reasoningEffort);
      managed.info = { ...describeWebConsoleRuntime(managed.runtime), modelSource: "local" };
    }
    // A new mission starts in the folder the operator last chose, so picking a folder once keeps working across missions.
    if (this.#lastWorkspacePath && this.#lastWorkspacePath !== this.#projectPath && isUsableWorkspace(this.#lastWorkspacePath)) {
      managed.workspacePath = this.#lastWorkspacePath; managed.execution = { ...managed.execution, workspacePath: this.#lastWorkspacePath };
    }
    this.#sessions.set(id, managed); this.#emitSession(managed); return this.#summary(managed);
  }
  get(id: string): ConsoleSessionSnapshot { return this.#snapshot(id) as ConsoleSessionSnapshot; }
  /** Opt-in bounded snapshot; see console-snapshot-window.ts for the contract. */
  getWindowed(id: string, options: SnapshotWindowOptions): WindowedConsoleSnapshot { return this.#snapshot(id, options) as unknown as WindowedConsoleSnapshot; }
  #snapshot(id: string, options?: SnapshotWindowOptions): ConsoleSessionSnapshot {
    const managed = this.#require(id); const session = managed.session;
    const allMessages = attributedMessages(session?.messages ?? managed.initialMessages, managed.userAttributions);
    const keep = options?.window;
    const messages = keep === undefined ? allMessages : allMessages.slice(-keep);
    const events = keep === undefined ? structuredClone(managed.events) : structuredClone(managed.events.slice(-keep));
    const summaryWorkers = options?.workers === "summary";
    const windowMeta = options ? { window: { messages: messages.length, messagesTotal: allMessages.length, firstMessageIndex: allMessages.length ? allMessages.length - messages.length : null, events: events.length, eventsTotal: managed.events.length, workers: summaryWorkers ? "summary" as const : "full" as const }, toolsOmitted: true as const } : {};
    return {
      session: this.#summary(managed), title: managed.title, cursor: managed.sequence,
      messages, events,
      pendingDecisions: [...managed.pending.values()].map((pending) => structuredClone(pending.decision)),
      ...windowMeta,
      execution: structuredClone(managed.execution), workers: (summaryWorkers ? [...managed.workers.values()].map(summarizeConsoleWorker) : this.workers(id)) as ConsoleWorker[], queuedMessages: structuredClone(managed.queued), ...(managed.pauseQueue && managed.queued.length ? { queuePausedReason: managed.pauseReason ?? "stopped" } : {}), runtime: managed.info ? structuredClone(managed.info) : null,
      workspacePath: managed.workspacePath ?? this.#projectPath,
      usage: { ...managed.usage },
      ...(managed.contextInputTokens !== undefined ? { contextInputTokens: managed.contextInputTokens } : {}),
      ...(managed.info?.contextWindowTokens != null ? { contextWindowTokens: managed.info.contextWindowTokens } : {}),
      lastOutcome: structuredClone(managed.lastOutcome), compaction: structuredClone(managed.compaction),
      objective: managed.objective, todos: structuredClone(managed.todos),
      ...(session?.sourceContext ? { sourceContext: structuredClone(session.sourceContext) } : {}),
      tools: options ? [] : this.#toolCatalog(session),
      ...(managed.pendingConfiguration ? { pendingConfiguration: structuredClone(managed.pendingConfiguration) } : {}),
      ...(managed.focusedFinding ? { focusedFinding: structuredClone(managed.focusedFinding) } : {}), ...(managed.stagedPrompt ? { stagedPrompt: managed.stagedPrompt } : {}),
    };
  }
  #toolCatalog(session: ConsoleSession | null): ConsoleSessionSnapshot["tools"] {
    return (session?.tools ?? []).map((tool) => ({ name: tool.name, description: tool.description, inputSchema: json({ type: "object", properties: tool.parameters, required: tool.required ?? [] }) }));
  }
  /** The per-session tool catalog, served separately (and cacheably) from windowed snapshots. */
  tools(id: string): ConsoleSessionSnapshot["tools"] { return this.#toolCatalog(this.#require(id).session); }
  /** Older-message paging for a live session. */
  messagesPage(id: string, options: { before?: number; limit: number }): MessagesPage {
    const managed = this.#require(id);
    return pageMessages(attributedMessages(managed.session?.messages ?? managed.initialMessages, managed.userAttributions), options);
  }
  eventsAfter(id: string, after = 0, options?: { resync?: boolean }): ConsoleEventsPage & { resync?: true } {
    const managed = this.#require(id);
    if (!Number.isSafeInteger(after) || after < 0) throw new ConsoleGatewayError("Event cursor must be a nonnegative safe integer.", 400);
    const gap = after > managed.sequence || after < (managed.events[0]?.sequence ?? managed.sequence + 1) - 1;
    if (gap && options?.resync) return { events: [], cursor: managed.sequence, gap: true, resync: true };
    return { events: structuredClone(managed.events.filter((event) => event.sequence > after)), cursor: managed.sequence, gap, ...(gap ? { snapshot: this.get(id) } : {}) };
  }
  /**
   * Resolves once the session has events newer than `after`, the wait elapses,
   * the session closes, or `signal` aborts.
   */
  waitForEvents(id: string, after: number, waitMs: number, signal?: AbortSignal): Promise<void> {
    const managed = this.#require(id);
    const ready = () => managed.sequence !== after || managed.status === "closed";
    if (waitMs <= 0 || ready() || signal?.aborted) return Promise.resolve();
    return new Promise<void>((resolve) => {
      const finish = () => { clearTimeout(timer); managed.listeners.delete(listener); signal?.removeEventListener("abort", finish); resolve(); };
      const listener = () => { if (ready()) finish(); };
      const timer = setTimeout(finish, waitMs);
      managed.listeners.add(listener); signal?.addEventListener("abort", finish, { once: true });
    });
  }
  subscribe(id: string, listener: (event: DesktopConsoleEvent) => void): () => void {
    const managed = this.#require(id); managed.listeners.add(listener); return () => managed.listeners.delete(listener);
  }
  /** `options.automated` marks a message sent by a schedule or trigger: if it cannot start when its turn comes, it is dropped so the messages behind it still run. */
  async send(id: string, value: unknown, author?: ConsoleMessageAuthor, options?: { automated?: boolean }): Promise<DesktopConsoleSession & { queuedMessageId?: string }> {
    const managed = this.#requireOpen(id);
    if (managed.forceStopBlocked) throw new ConsoleGatewayError(managed.forceStopBlocked, 409);
    if (managed.workflowDraining) throw new ConsoleGatewayError("Wait for the queued automation launch and decisions to finish.", 409);
    const input = messageInput(value);
    const attribution = author === undefined ? undefined : serverAuthorSchema.parse(author);
    if (input.workerId && input.attachments?.some(item => item.kind === "image")) throw new ConsoleGatewayError("Image attachments are not supported in agent messages yet.", 400);
    if (input.workerId) return this.sendWorker(id, input.workerId, input.text, attribution);
    const settling = () => (managed.configuration || managed.initialization) && !managed.turn && !managed.pending.size && managed.status === "ready";
    if (settling()) {
      // A folder change applies in the background after its reply (it starts the engine session, then switches folders). A first prompt sent
      // right behind it waits for that instead of being refused as busy, and is not run in the old folder if the change failed.
      // The slots are cleared by the applying call's `finally`, a few microtasks after it settles, so wait for the slots themselves.
      let failed: unknown;
      while (settling()) await Promise.allSettled([managed.configuration, managed.initialization]).then(results => { for (const r of results) if (r.status === "rejected") failed ??= r.reason; });
      if (failed !== undefined) throw new ConsoleGatewayError(`The pending change could not be applied: ${errorMessage(failed)}`, 409);
      this.#requireOpen(id);
    }
    if (managed.turn || managed.initialization || managed.configuration || managed.status === "working" || managed.pending.size) {
      if (input.mode !== "queue" && input.mode !== "steer") throw new ConsoleGatewayError("Console thread is already processing a turn; choose queue or steer.", 409);
      if (managed.queued.length >= MAX_QUEUED_MESSAGES) throw new ConsoleGatewayError("The message queue is full.", 409);
      const queuedMessageId = this.#createId();
      managed.queued.push({ id: queuedMessageId, text: input.text, ...(input.attachments ? { attachments: input.attachments } : {}), createdAt: this.#now().toISOString(), ...(attribution ? { author: attribution } : {}) }); managed.pauseQueue = false;
      if (options?.automated) (managed.automatedQueued ??= new Set()).add(queuedMessageId);
      this.#emit(managed, { type: "queued", messages: structuredClone(managed.queued) });
      if (input.mode === "steer" && managed.abort) this.#cancelTurn(managed);
      return { ...this.#summary(managed), queuedMessageId };
    }
    await this.#assertWorkspaceReadable(managed);
    await this.#startTurn(managed, input.text, attribution, input.attachments, options?.automated ? { untrusted: true } : undefined); return this.#summary(managed);
  }
  /**
   * Before the first model turn, ask once (cached) whether macOS lets this server into the working folder, so a refusal is
   * reported as one clear message instead of an EPERM in the middle of a turn. Only protected locations are checked.
   */
  async #assertWorkspaceReadable(managed: ManagedSession): Promise<void> {
    const directory = managed.workspacePath ?? this.#projectPath;
    if (!directory || !protectedFolderName(directory)) return;
    const check = await folderChecks.settled(directory, { retry: true });
    if (check.state === "allowed" || check.state === "error") { if (managed.workspaceError?.path === directory) { managed.workspaceError = undefined; this.#emitSession(managed); } return; }
    const message = blockedAtThreadStart(check);
    managed.workspaceError = { path: directory, message, at: this.#now().toISOString() };
    this.#emitSession(managed);
    throw new ConsoleGatewayError(message, 409);
  }
  /** Re-run the last turn (failed or stopped): its user message and everything after it are dropped first, so the retry never adds a second copy. */
  async retry(id: string, value: unknown, author?: ConsoleMessageAuthor): Promise<DesktopConsoleSession & { queuedMessageId?: string }> {
    const managed = this.#requireOpen(id); this.#assertIdle(managed);
    const session = await this.#ensureSession(managed);
    const messages = session.messages;
    let index = messages.length - 1;
    while (index >= 0 && !(messages[index]!.role === "user" && messages[index]!.content.some(block => block.type === "text" || block.type === "image"))) index--;
    if (index < 0) throw new ConsoleGatewayError("This thread has no turn to retry.", 409);
    const input = messageInput(value);
    if (input.workerId || input.mode === "queue" || input.mode === "steer") throw new ConsoleGatewayError("Retry runs immediately in the thread itself.", 400);
    messages.splice(index);
    managed.userAttributions.pop();
    return this.send(id, input, author);
  }
  async cancel(id: string): Promise<DesktopConsoleSession> {
    const managed = this.#requireOpen(id);
    if (!managed.turn && !managed.initialization) throw new ConsoleGatewayError("Console thread has no active turn or initialization to cancel.", 409);
    managed.pauseQueue = true; managed.pauseReason = "stopped"; this.#cancelTurn(managed); return this.#summary(managed);
  }
  forceStop(id: string): Promise<DesktopConsoleSession> { return forceStop(this.#host, id); }
  sendQueuedNow(id: string, value: unknown): DesktopConsoleSession {
    const managed = this.#requireOpen(id);
    if (typeof value !== "string" || !value.trim()) throw new ConsoleGatewayError("Choose a queued message to send.", 409);
    const index = managed.queued.findIndex(message => message.id === value);
    if (index < 0) throw new ConsoleGatewayError("Queued message has already started or was removed.", 404);
    if (managed.workflowDraining || managed.initialization || managed.configuration || managed.pendingConfiguration
      || (managed.pending.size > 0 && !managed.abort)) {
      throw new ConsoleGatewayError("Wait for pending initialization, configuration or automation decisions before sending now.", 409);
    }
    // Reorder the retained object atomically; never construct another user message.
    const [selected] = managed.queued.splice(index, 1);
    managed.queued.unshift(selected!);
    managed.pauseQueue = false;
    this.#emit(managed, { type: "queued", messages: structuredClone(managed.queued) });
    this.#save(managed);
    if (managed.abort && managed.turn) this.#cancelTurn(managed);
    else void this.#processIdleWork(managed);
    return this.#summary(managed);
  }
  removeQueued(id: string, value?: unknown): DesktopConsoleSession {
    const managed = this.#requireOpen(id);
    if (value === undefined) managed.queued = [];
    else {
      const messageId = text(value, "Queued message ID", 256);
      const index = managed.queued.findIndex((message) => message.id === messageId);
      if (index < 0) throw new ConsoleGatewayError("Queued message has already started or was removed.", 404);
      managed.queued.splice(index, 1);
    }
    this.#emit(managed, { type: "queued", messages: structuredClone(managed.queued) }); this.#save(managed);
    void this.#processIdleWork(managed);
    return this.#summary(managed);
  }
  resolveDecision(id: string, decisionId: string, raw: unknown): DesktopConsoleSession { return resolveDecision(this.#host, id, decisionId, raw); }
  async clear(id: string): Promise<DesktopConsoleSession> {
    const managed = this.#requireOpen(id); this.#assertIdle(managed);
    managed.executionEpoch++;
    managed.session?.clearConversation(); managed.initialMessages = []; managed.userAttributions = []; managed.queued = []; managed.objective = ""; managed.todos = null;
    managed.lastOutcome = null; managed.compaction = null; managed.contextInputTokens = undefined;
    // clear is a conversation operation, not revocation of granted/denied authorization or worker cleanup.
    managed.events = []; this.#emit(managed, { type: "clear" }); this.#save(managed); this.#emitSession(managed); return this.#summary(managed);
  }
  async continue(id: string, value: unknown = {}, author?: ConsoleMessageAuthor): Promise<DesktopConsoleSession> {
    const managed = this.#requireOpen(id); this.#assertIdle(managed);
    if (managed.lastOutcome?.stopReason !== "output_cap") throw new ConsoleGatewayError("This thread has no output-capped turn to continue.", 409);
    const raw = object(value, "Continuation"); allowedKeys(raw, ["text"]);
    const remaining = raw.text === undefined
      ? "Continue the remaining task from the retained observations and plan. Do not replay completed tool calls or incomplete function calls. Keep the next answer concise."
      : text(raw.text, "Remaining task", MAX_MESSAGE_LENGTH);
    return this.send(id, remaining, author);
  }
  configure(id: string, value: unknown): Promise<DesktopConsoleSession> { return configure(this.#host, id, value); }
  reloadConnection(id: string): Promise<DesktopConsoleSession> { return reloadConnection(this.#host, id); }
  async setRuntime(id: string, value: unknown): Promise<DesktopConsoleSession> { return this.configure(id, { runtime: value }); }
  async setAutonomy(id: string, value: unknown): Promise<DesktopConsoleSession> { return this.configure(id, { autonomyMode: value }); }
  save(id: string): ConsoleSavedSession {
    const managed = this.#require(id); if (!this.#save(managed)) throw new ConsoleGatewayError("The private transcript could not be saved.", 500);
    return this.loadSaved(managed.savedId ?? managed.id).meta;
  }
  /** Preserve a private branch without rebinding its live execution or saved ID. */
  saveAs(id: string): ConsoleSavedSession {
    const managed = this.#require(id);
    if (managed.initialization || managed.resumePending) throw new ConsoleGatewayError("Wait for thread initialization before preserving a private snapshot.", 409);
    if (managed.status === "closed") throw new ConsoleGatewayError("Console thread is closed.", 410);
    if (managed.turn || managed.configuration || managed.pendingConfiguration || managed.pending.size || managed.workflowDraining
      || managed.status === "working" || (managed.status === "cancelling" && !managed.forceStopBlocked)
      || [...managed.workers.values()].some(worker => Object.hasOwn(ACTIVE_WORKERS, worker.status))) throw new ConsoleGatewayError("Wait for owned work to stop before preserving a private snapshot.", 409);
    const snapshotId = randomUUID();
    const snapshot = this.#privateTranscript(managed, snapshotId);
    if (!createSessionSnapshot(snapshot, this.#options.homeDir)) throw new ConsoleGatewayError("The private snapshot could not be created; existing transcripts were not replaced.", 500);
    return this.loadSaved(snapshotId).meta;
  }
  async archive(id: string): Promise<ConsoleSavedSession> {
    const managed = this.#require(id);
    await this.close(id);
    return this.archiveSaved(managed.savedId ?? managed.id, { archived: true });
  }
  archiveSaved(id: string, value: unknown): ConsoleSavedSession {
    const raw = object(value, "Archive configuration"); allowedKeys(raw, ["archived"]);
    if (typeof raw.archived !== "boolean") throw new ConsoleGatewayError("archived must be a boolean.", 400);
    for (const managed of this.#sessions.values()) if (managed.status !== "closed" && (managed.id === id || managed.savedId === id)) throw new ConsoleGatewayError("Close the active thread before changing its saved archive state.", 409);
    this.#stored(id);
    if (!setSessionArchived(id, raw.archived, this.#options.homeDir)) throw new ConsoleGatewayError("The archive state could not be saved.", 500);
    return this.loadSaved(id).meta;
  }
  #savedQuery(value: unknown): { cwd?: string; limit?: number } {
    const raw = object(value, "Saved session query"); allowedKeys(raw, ["cwd", "limit"]);
    if (raw.limit !== undefined && (!Number.isSafeInteger(raw.limit) || (raw.limit as number) < 1 || (raw.limit as number) > 1_000)) throw new ConsoleGatewayError("Saved thread limit must be 1–1,000.", 400);
    return { ...(raw.cwd !== undefined ? { cwd: text(raw.cwd, "Working directory", MAX_TARGET_LENGTH) } : {}), ...(raw.limit !== undefined ? { limit: raw.limit as number } : {}) };
  }
  listSaved(value: unknown = {}): ConsoleSavedSession[] {
    return listSessions(this.#options.homeDir, this.#savedQuery(value));
  }
  /** Non-blocking, index-cached variant used by the HTTP poll path. */
  listSavedAsync(value: unknown = {}): Promise<ConsoleSavedSession[]> {
    return listSessionsAsync(this.#options.homeDir, this.#savedQuery(value));
  }
  search(value: unknown = {}): Promise<{ results: ChatSearchResult[]; hasMore: boolean; nextOffset: number | null; truncated: boolean }> { return search(this.#host, value); }
  loadSaved(id: string): { meta: ConsoleSavedSession; messages: ConsolePublicMessage[] } {
    const stored = this.#stored(id); const { messages, consoleState: _displayOnly, ...meta } = stored; return { meta, messages: attributedMessages(messages, stored.consoleState?.userAttributions ?? []) };
  }
  /** Read-only, optionally windowed saved transcript; never starts a session. */
  savedTranscript(id: string, options: { before?: number; limit?: number; window?: number } = {}): MessagesPage & { meta: ConsoleSavedSession } {
    const { meta, messages } = this.loadSaved(id);
    const limit = options.window ?? options.limit ?? Math.max(1, messages.length);
    return { meta, ...pageMessages(messages, { ...(options.before !== undefined ? { before: options.before } : {}), limit: Math.max(1, limit) }) };
  }
  resume(id: string, value: unknown = {}): Promise<DesktopConsoleSession> { return resume(this.#host, id, value); }
  deleteSaved(id: string): void {
    this.#stored(id);
    const protectedIds = new Set([...this.#sessions.values()].filter((managed) => managed.status !== "closed").flatMap((managed) => [managed.id, ...(managed.savedId ? [managed.savedId] : [])]));
    if (protectedIds.has(id)) throw new ConsoleGatewayError("Close the live conversation before deleting its saved transcript.", 409);
    if (!deleteSession(id, this.#options.homeDir, { protectedIds })) throw new ConsoleGatewayError("Saved transcript could not be deleted.", 500);
  }
  export(id: string): ConsolePublicExport { const managed = this.#require(id); return { ...publicExport(managed.session?.messages ?? managed.initialMessages), source: "canonical-root-history" }; }
  exportSaved(id: string): ConsolePublicExport { return publicExport(this.#stored(id).messages); }
  exportWorker(id: string, workerId: string): ConsolePublicExport { return exportWorker(this.#host, id, workerId); }
  workers(id: string): ConsoleWorker[] { return [...this.#require(id).workers.values()].map((worker) => structuredClone(worker)); }
  worker(id: string, workerId: string): ConsoleWorker {
    const worker = this.#require(id).workers.get(workerId); if (!worker) throw new ConsoleGatewayError("Agent does not belong to this thread.", 404); return structuredClone(worker);
  }
  sendWorker(id: string, workerId: string, value: unknown, author?: ConsoleMessageAuthor): DesktopConsoleSession {
    const managed = this.#requireOpen(id); const body = text(value, "Worker message", MAX_OPERATOR_TEXT_LENGTH); const worker = managed.workers.get(workerId);
    const attribution = author === undefined ? undefined : serverAuthorSchema.parse(author);
    if (!worker || !Object.hasOwn(ACTIVE_WORKERS, worker.status)) throw new ConsoleGatewayError("Agent is not reachable in this thread.", 404);
    if (managed.execution.backend === "smolvm") throw new ConsoleGatewayError("Worker messages must be delivered inside the isolated workspace. Host mailbox delivery is refused until the guest messaging bridge is available.", 409);
    const settings = getSettings();
    const result = sendOperatorMessage({ selfId: "Main", selfRole: "operator", siblingChannelEnabled: false, operatorChannelEnabled: settings.allowSubagentOperatorMessaging, projectPath: managed.workspacePath ?? this.#projectPath, homeDir: managed.messagingHome, knownPeerIds: [...managed.workers.values()].filter((worker) => Object.hasOwn(ACTIVE_WORKERS, worker.status)).map((worker) => worker.id) }, workerId, body, this.#now().getTime());
    if (!result.ok) throw new ConsoleGatewayError(result.reason ?? "Worker message could not be delivered.", 409);
    worker.operatorMessages ??= [];
    worker.operatorMessages.push({ id: this.#createId(), text: clampOutboundBody(body).body, createdAt: this.#now().toISOString(), ...(attribution ? { author: attribution } : {}) });
    this.#emitWorker(managed, worker, undefined, worker.operatorMessages.at(-1));
    this.#emit(managed, { type: "notice", text: `Message delivered to ${worker.name}${result.truncated ? " (truncated by the mailbox limit)" : ""}.` }); return this.#summary(managed);
  }
  async stopWorker(id: string, workerId: string): Promise<ConsoleWorker> {
    const managed = this.#requireOpen(id); this.worker(id, workerId);
    if (!managed.session || !await managed.session.stopPersistentAgent(workerId)) throw new ConsoleGatewayError("Worker is no longer running.", 409);
    const subtree = new Set([workerId]); let added: boolean;
    do { added = false; for (const worker of managed.workers.values()) if (subtree.has(worker.parentId) && !subtree.has(worker.id)) { subtree.add(worker.id); added = true; } } while (added);
    for (const worker of managed.workers.values()) if (subtree.has(worker.id)) { worker.status = "stopped"; this.#emitWorker(managed, worker); }
    return this.worker(id, workerId);
  }
  async drainWorkers(id: string): Promise<DesktopConsoleSession> {
    const managed = this.#requireOpen(id); await managed.session?.stopPersistentAgents();
    for (const worker of managed.workers.values()) if (Object.hasOwn(ACTIVE_WORKERS, worker.status)) { worker.status = "stopped"; this.#emitWorker(managed, worker); }
    if (managed.pendingConfiguration && !managed.turn) await this.#applyPendingConfiguration(managed);
    return this.#summary(managed);
  }
  /** Reopen working context for a durable schedule without restoring old grants or sending saved messages. */
  async prepareScheduledWorkflowOwner(id: string): Promise<string> {
    const existing = [...this.#sessions.values()].find(managed => managed.status !== "closed" && (managed.id === id || managed.savedId === id));
    if (existing) return existing.id;
    return (await this.resume(id)).id;
  }
  async close(id: string): Promise<void> {
    const managed = this.#require(id); if (managed.status === "closed") return;
    for (const request of managed.workflowRequests.values()) if (request.status !== "launched") { request.abort.abort(); request.status = "cancelled"; }
    if (managed.modelRelayId) this.#options.remoteProviderRelays?.close(managed.modelRelayId);
    managed.status = "closed"; managed.pauseQueue = true; managed.queued = []; managed.abort?.abort(); this.#denyDecisions(managed);
    this.#emitSession(managed);
    if (managed.initialization && managed.session?.forceStop) {
      try { await managed.session.forceStop(); }
      catch { /* The initialization catch retains and persists unconfirmed ownership. */ }
      finally { managed.rejectInitialization?.(new Error("Owned startup execution was closed; the original request was not dispatched.")); }
    }
    await managed.initialization?.catch(() => undefined); await managed.configuration?.catch(() => undefined); await managed.turn;
    if (!managed.skipSaveOnClose) this.#save(managed);
    managed.busUnsubscribe?.(); managed.busUnsubscribe = null;
    try { await managed.session?.cleanup(); } finally { if (managed.messagingHome) rmSync(managed.messagingHome, { recursive: true, force: true }); }
  }
  /** Close and forget every live conversation that owns a saved transcript, so it can be deleted. */
  async #closeOwners(savedId: string, ...extra: string[]): Promise<void> {
    const owners = [...this.#sessions.values()].filter((other) => extra.includes(other.id) || other.id === savedId || other.savedId === savedId);
    for (const owner of owners) { await this.close(owner.id); this.#sessions.delete(owner.id); }
  }
  /** Delete a saved transcript, first closing any live conversation resumed from it. */
  async removeSaved(id: string): Promise<void> {
    this.#stored(id);
    this.#deleting.add(id);
    try { await this.#closeOwners(id); this.deleteSaved(id); }
    finally { this.#deleting.delete(id); }
  }
  async delete(id: string): Promise<{ sessionId: string; savedId?: string }> {
    const managed = this.#require(id); const savedId = managed.savedId ?? managed.id;
    this.#deleting.add(savedId); this.#deleting.add(id);
    try {
      await this.#closeOwners(savedId, id);
      const saved = loadSession(savedId, this.#options.homeDir);
      if (saved) this.deleteSaved(savedId);
      return { sessionId: id, ...(saved ? { savedId } : {}) };
    } finally { this.#deleting.delete(savedId); this.#deleting.delete(id); }
  }
  /**
   * Close sessions that were opened by resuming a saved transcript but never
   * used: no turn, queue, decision, active worker or subscriber, an unchanged
   * message list, and no event for `maxIdleMs`. They hold an engine/MCP session
   * for nothing; the saved transcript is untouched (not rewritten on close).
   * Returns the closed session ids.
   */
  async reapIdleResumed(maxIdleMs: number): Promise<string[]> {
    const nowMs = this.#now().getTime(); const reaped: string[] = [];
    for (const managed of [...this.#sessions.values()]) {
      if (managed.status !== "ready" || !managed.savedId || managed.resumePending) continue;
      if (managed.turn || managed.initialization || managed.configuration || managed.pending.size || managed.queued.length || managed.listeners.size || managed.workflowRequests.size || managed.workflowDraining) continue;
      if ([...managed.workers.values()].some((worker) => Object.hasOwn(ACTIVE_WORKERS, worker.status))) continue;
      if (!managed.session || managed.resumeBaseline === undefined || managed.session.messages.length !== managed.resumeBaseline) continue;
      if (nowMs - Date.parse(managed.updatedAt) < maxIdleMs) continue;
      managed.skipSaveOnClose = true;
      try { await this.close(managed.id); reaped.push(managed.id); } catch { managed.skipSaveOnClose = false; }
    }
    return reaped;
  }
  async closeAll(): Promise<void> { await Promise.all([...this.#sessions.keys()].map((id) => this.close(id))); }
  get #projectPath(): string { return this.#options.projectPath ?? process.cwd(); }
  #assertIdle(managed: ManagedSession): void {
    if (managed.forceStopBlocked) throw new ConsoleGatewayError(managed.forceStopBlocked, 409);
    if (managed.status === "closed") throw new ConsoleGatewayError("Console thread is closed.", 410);
    if (managed.turn || managed.initialization || managed.configuration || managed.pending.size) throw new ConsoleGatewayError("Wait for the current turn and decisions to finish.", 409);
  }
  #ensureSession(managed: ManagedSession): Promise<ConsoleSession> { return ensureSession(this.#host, managed); }
  #skillAuthoring(managed: ManagedSession): Exclude<NonNullable<ConsoleSessionConfig["skillAuthoring"]>, Function> | undefined { return skillAuthoring(this.#host, managed); }

  #workflowAuthoring(managed: ManagedSession): NonNullable<ConsoleSessionConfig["workflowAuthoring"]> { return workflowAuthoring(this.#host, managed); }

  #decisionCallbacks(managed: ManagedSession): Pick<ConsoleSessionConfig, "approveTool" | "askOperator"> { return decisionCallbacks(this.#host, managed); }

  #startTurn(managed: ManagedSession, body: string, author?: ConsoleMessageAuthor, attachments?: ConsoleMessageInput["attachments"], options?: { untrusted?: boolean }): Promise<void> { return startTurn(this.#host, managed, body, author, attachments, options); }
  #saveTurnStart(managed: ManagedSession, prompt: string): void { return saveTurnStart(this.#host, managed, prompt); }
  #chargeAuxiliary(managed: ManagedSession, usage: { inputTokens: number; outputTokens: number; cachedInputTokens?: number; cacheWriteTokens?: number } | undefined, model: string | undefined): void { return chargeAuxiliary(this.#host, managed, usage, model); }
  #generateTitle(managed: ManagedSession, userText: string, assistantText: string): Promise<{ title: string; source: "model" | "fallback" } | undefined> { return generateTitle(this.#host, managed, userText, assistantText); }
  #autoTitle(managed: ManagedSession, userText: string, assistantText: string): Promise<void> { return autoTitle(this.#host, managed, userText, assistantText); }
  /** Explicit operator request: re-title from the first exchange, replacing any current title. */
  regenerateTitle(id: string): Promise<{ title: string; source: "model" | "fallback"; session: DesktopConsoleSession }> { return regenerateTitle(this.#host, id); }
  #workflowCallbacks(managed: ManagedSession): NonNullable<ConsoleSessionConfig["workflowLifecycle"]> { return workflowCallbacks(this.#host, managed); }
  #workflowRequestView(request: QueuedWorkflowRequest) { return workflowRequestView(this.#host, request); }
  #drainWorkflowRequest(managed: ManagedSession, request: QueuedWorkflowRequest): Promise<void> { return drainWorkflowRequest(this.#host, managed, request); }
  #processIdleWork(managed: ManagedSession): Promise<void> { return processIdleWork(this.#host, managed); }
  #outcome(outcome: EngineTurnOutcome): ConsoleTurnOutcome { return consoleTurnOutcome(this.#host, outcome); }
  #clearCancellation(managed: ManagedSession): void { return clearCancellation(this.#host, managed); }
  #cancelTurn(managed: ManagedSession): void { return cancelTurn(this.#host, managed); }
  #syncSessionRuntime(managed: ManagedSession, value: Parameters<ConsoleSession["reconfigureRuntime"]>[0]): Promise<void> { return syncSessionRuntime(this.#host, managed, value); }

  #applyPendingConfiguration(managed: ManagedSession): Promise<void> { return applyPendingConfiguration(this.#host, managed); }
  #requestDecision(managed: ManagedSession, input: Omit<DesktopConsoleDecision, "id" | "context" | "ownerId">, ownerId: string, signal?: AbortSignal, validate?: PendingDecision["validate"], modeBasedToolApproval = false, timeoutMs?: number): Promise<ResolvedDecision> { return requestDecision(this.#host, managed, input, ownerId, signal, validate, modeBasedToolApproval, timeoutMs); }
  #canApproveModeDecision(managed: ManagedSession, ownerId: string | undefined, signal?: AbortSignal): boolean { return canApproveModeDecision(this.#host, managed, ownerId, signal); }
  #approveModeDecisions(managed: ManagedSession): void { return approveModeDecisions(this.#host, managed); }
  #denyDecisions(managed: ManagedSession, ownerId?: string): void { return denyDecisions(this.#host, managed, ownerId); }
  #refreshStatus(managed: ManagedSession): void {
    if (managed.status !== "closed") managed.status = managed.forceStopBlocked || (managed.cancellation && (managed.turn || managed.initialization)) ? "cancelling" : managed.pending.size ? "waiting" : managed.turn || managed.initialization ? "working" : managed.status === "failed" ? "failed" : "ready";
    this.#emitSession(managed);
  }
  #subscribeBus(managed: ManagedSession): void { return subscribeBus(this.#host, managed); }
  #nativeSavedMessages(messages: unknown[]): NativeMessage[] { return nativeSavedMessages(this.#host, messages); }
  #emitWorker(managed: ManagedSession, worker: ConsoleWorker, turn?: number, operatorMessage?: ConsoleQueuedMessage): void {
    const { transcript, operatorMessages: _messages, ...roster } = worker;
    const latest = turn === undefined ? undefined : transcript.find((entry) => entry.turn === turn);
    this.#emit(managed, { type: "worker", incremental: true, worker: structuredClone({ ...roster, transcript: latest ? [latest] : [], ...(operatorMessage ? { operatorMessages: [operatorMessage] } : {}) }) });
  }
  #stored(id: string): StoredSession {
    if (!isValidSessionId(id)) throw new ConsoleGatewayError("Invalid saved thread ID.", 400);
    const stored = loadSession(id, this.#options.homeDir); if (!stored) throw new ConsoleGatewayError("Saved transcript was not found.", 404); return stored;
  }
  #save(managed: ManagedSession): boolean { return save(this.#host, managed); }
  #privateTranscript(managed: ManagedSession, id: string): StoredSession { return privateTranscript(this.#host, managed, id); }
  #withCallId(call: ToolCall): DesktopConsoleToolCall { let id = this.#callIds.get(call); if (!id) { id = this.#createId(); this.#callIds.set(call, id); } return { id, name: call.name, arguments: json(call.arguments) }; }
  #emitToolResult(managed: ManagedSession, call: ToolCall, result: ToolResult): void {
    this.#emit(managed, { type: "tool-result", call: this.#withCallId(call), result: json(result) });
  }
  #summary(managed: ManagedSession): DesktopConsoleSession {
    const accessProgram = managed.runtime?.cyberAccessProgramConfiguration?.();
    if (managed.info && accessProgram) managed.info = { ...managed.info, accessProgram: { ...accessProgram, requested: accessProgram.requested ?? null } };
    return { id: managed.id, ...(managed.workflowId ? { workflowId: managed.workflowId } : {}), ...(managed.skillId ? { skillId: managed.skillId } : {}), ...(managed.parentSessionId ? { parentSessionId: managed.parentSessionId } : {}), ...(managed.skillAllowList ? { skillAllowList: [...managed.skillAllowList] } : {}), ...(managed.savedId ? { savedId: managed.savedId } : {}), role: managed.role, autonomyMode: "changes", webSearchEnabled: managed.session?.webSearchEnabled ?? managed.webSearchEnabled, ...(managed.workerPolicy !== undefined ? { workerPolicy: structuredClone(managed.workerPolicy) } : {}), status: managed.status, ...(managed.cancellation ? { cancellation: structuredClone(managed.cancellation) } : {}), createdAt: managed.createdAt, updatedAt: new Date(managed.activityAt).toISOString(), title: managed.title, titleSource: managed.titleSource, messageCount: (managed.session?.messages ?? managed.initialMessages).length + managed.queued.length, ...(managed.lastOutcome?.error || managed.costCeilingExceeded ? { lastTurnFailed: true } : {}), ...(managed.costCeilingUsd !== undefined ? { costCeilingUsd: managed.costCeilingUsd } : {}), ...(managed.costCeilingExceeded ? { costCeilingExceeded: true } : {}), ...(managed.lastOutcome && turnEndingKind({ ...managed.lastOutcome, silentWork: managed.lastTurnSilentWork ?? true }) ? { lastTurnIncomplete: true } : {}), execution: structuredClone(managed.execution), workspacePath: managed.workspacePath ?? this.#projectPath, ...(managed.workspaceError ? { workspaceError: { ...managed.workspaceError } } : {}), ...(managed.info ? { runtime: structuredClone(managed.info) } : {}), ...(managed.pendingConfiguration ? { pendingConfiguration: structuredClone(managed.pendingConfiguration) } : {}) };
  }
  #emitSession(managed: ManagedSession): void { this.#emit(managed, { type: "session", session: this.#summary(managed) }); }
  #emit(managed: ManagedSession, payload: DesktopConsoleEventPayload): void {
    const event: DesktopConsoleEvent = { ...payload, schemaVersion: DESKTOP_CONSOLE_SCHEMA_VERSION, sessionId: managed.id, sequence: ++managed.sequence, occurredAt: this.#now().toISOString() };
    managed.updatedAt = event.occurredAt; if (ACTIVITY_EVENTS.has(event.type)) managed.activityAt = Date.parse(event.occurredAt); managed.events.push(event); if (managed.events.length > MAX_EVENTS) managed.events.splice(0, managed.events.length - MAX_EVENTS);
    for (const listener of managed.listeners) { try { listener(structuredClone(event)); } catch { /* A disconnected client cannot interrupt an engine turn. */ } }
  }
  #require(id: string): ManagedSession { if (typeof id !== "string" || !isValidSessionId(id)) throw new ConsoleGatewayError("Invalid console thread ID.", 400); const managed = this.#sessions.get(id); if (!managed) throw new ConsoleGatewayError("Console thread was not found.", 404); return managed; }
  #requireOpen(id: string): ManagedSession { const managed = this.#require(id); if (managed.status === "closed") throw new ConsoleGatewayError("Console thread is closed.", 410); return managed; }
  /** The moved modules reach the gateway only through this object: each member forwards to the gateway member of the same name. */
  #createHost(): GatewayHost {
    const projectPath = () => this.#projectPath; const workflow = () => this.#workflowLifecycle; const schedule = () => this.#scheduleLifecycle;
    const lastPath = () => this.#lastWorkspacePath; const setLastPath = (value: string | undefined) => { this.#lastWorkspacePath = value; };
    return {
      sessions: this.#sessions,
      deleting: this.#deleting,
      options: this.#options,
      now: () => this.#now(),
      createId: () => this.#createId(),
      skillActor: this.#skillActor,
      get projectPath() { return projectPath(); },
      get workflowLifecycle() { return workflow(); },
      get scheduleLifecycle() { return schedule(); },
      get lastWorkspacePath() { return lastPath(); },
      set lastWorkspacePath(value) { setLastPath(value); },
      applyPendingConfiguration: (...args) => this.#applyPendingConfiguration(...args),
      approveModeDecisions: (...args) => this.#approveModeDecisions(...args),
      assertIdle: (...args) => this.#assertIdle(...args),
      autoTitle: (...args) => this.#autoTitle(...args),
      canApproveModeDecision: (...args) => this.#canApproveModeDecision(...args),
      cancelTurn: (...args) => this.#cancelTurn(...args),
      chargeAuxiliary: (...args) => this.#chargeAuxiliary(...args),
      clearCancellation: (...args) => this.#clearCancellation(...args),
      configure: (...args) => this.configure(...args),
      createRecord: (...args) => this.#createRecord(...args),
      decisionCallbacks: (...args) => this.#decisionCallbacks(...args),
      denyDecisions: (...args) => this.#denyDecisions(...args),
      drainWorkflowRequest: (...args) => this.#drainWorkflowRequest(...args),
      emit: (...args) => this.#emit(...args),
      emitSession: (...args) => this.#emitSession(...args),
      emitToolResult: (...args) => this.#emitToolResult(...args),
      emitWorker: (...args) => this.#emitWorker(...args),
      ensureSession: (...args) => this.#ensureSession(...args),
      generateTitle: (...args) => this.#generateTitle(...args),
      nativeSavedMessages: (...args) => this.#nativeSavedMessages(...args),
      outcome: (...args) => this.#outcome(...args),
      privateTranscript: (...args) => this.#privateTranscript(...args),
      processIdleWork: (...args) => this.#processIdleWork(...args),
      refreshStatus: (...args) => this.#refreshStatus(...args),
      requestDecision: (...args) => this.#requestDecision(...args),
      require: (...args) => this.#require(...args),
      requireOpen: (...args) => this.#requireOpen(...args),
      save: (...args) => this.#save(...args),
      saveTurnStart: (...args) => this.#saveTurnStart(...args),
      skillAuthoring: (...args) => this.#skillAuthoring(...args),
      startTurn: (...args) => this.#startTurn(...args),
      stored: (...args) => this.#stored(...args),
      subscribeBus: (...args) => this.#subscribeBus(...args),
      summary: (...args) => this.#summary(...args),
      syncSessionRuntime: (...args) => this.#syncSessionRuntime(...args),
      withCallId: (...args) => this.#withCallId(...args),
      worker: (...args) => this.worker(...args),
      workers: (...args) => this.workers(...args),
      workflowAuthoring: (...args) => this.#workflowAuthoring(...args),
      workflowCallbacks: (...args) => this.#workflowCallbacks(...args),
      workflowRequestView: (...args) => this.#workflowRequestView(...args),
    };
  }
}
