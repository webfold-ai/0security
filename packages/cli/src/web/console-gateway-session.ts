import { ConsoleGatewayError, type GatewayHost, type ManagedSession } from "./console-gateway-types.js";
import { errorMessage, json, record } from "./console-gateway-input.js";
import { loadOperatorInstructions } from "./operator-instructions.js";
import { connectConsoleMcp, consoleAgentScope, scopeConsoleHost } from "../console-mcp.js";
import { connectExtensionMcp, connectExtensionRuns } from "../console-extension-mcp.js";
import { SecurityWorkflowStore, resolveOsecDbPath } from "@0/engine/storage";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { eventBus, type ConsoleSession, type ConsoleSessionConfig, type McpToolHost, type SubagentLifecyclePayload, type SubagentMessagePayload, type SubagentProgressPayload, type ToolCall } from "@0/engine";
import type { ConsoleJsonValue, ConsoleWorker } from "@0/engine/shared";
import { createLocalConsoleSession } from "../console-session.js";
import { createHostConsoleSession, hostConsoleSessionSupport } from "../host-console-session.js";
import { hostConsoleLaunch } from "../host-console-launch.js";
import { consoleExecutionProfile } from "../console-execution.js";
import { getSettings } from "../state/settings-store.js";
import { createWebConsoleRuntime } from "./operator-services.js";

export async function ensureSession(host: GatewayHost, managed: ManagedSession): Promise<ConsoleSession> {
  if (managed.forceStopBlocked) throw new ConsoleGatewayError(managed.forceStopBlocked, 409);
  if (managed.requiresModelRelay && !managed.modelRelayId) throw new ConsoleGatewayError("Reconnect the local model source before continuing this remote thread.", 409);
  if (managed.initialization) return managed.initialization;
  if (managed.session) {
    if (!host.options.createSession && managed.execution.backend !== consoleExecutionProfile(host.options.homeDir)) throw new ConsoleGatewayError("The execution profile changed. Start a new thread or resume its checkpoint with the selected profile before running more work.", 409);
    return managed.session;
  }
  host.subscribeBus(managed);
  const initialize = (async () => {
    let session: ConsoleSession | undefined;
    try {
      managed.messagingHome ??= mkdtempSync(join(tmpdir(), "0-web-messaging-"));
      const settings = getSettings();
      const callbacks = { ...host.decisionCallbacks(managed), workflowAuthoring: host.workflowAuthoring(managed), ...((host.workflowLifecycle || host.scheduleLifecycle) ? { workflowLifecycle: host.workflowCallbacks(managed) } : {}) };
      const skillAuthoring = host.options.skillAuthoring ? () => host.skillAuthoring(managed) : undefined;
      const skillEditor = managed.skillId ? { read: async () => { const value = await host.skillAuthoring(managed)?.read(managed.skillId!); return value as { id: string; name: string; revision: string; writable: boolean } | undefined; } } : undefined;
      const skillDiscoveryOptions = host.options.skillDiscoveryOptions || managed.skillAllowList
        ? () => ({ ...host.options.skillDiscoveryOptions?.(managed.workspacePath ?? host.projectPath ?? process.cwd()), ...(managed.skillAllowList ? { allowedSkillIds: [...managed.skillAllowList] } : {}) })
        : undefined;
      if (managed.modelRelayId && consoleExecutionProfile(host.options.homeDir) === "smolvm") throw new ConsoleGatewayError("Local model relays currently require the operator-selected execution profile on this engine.", 409);
      if (host.options.createSession) {
        if (managed.selection.cyberAccessProgram != null) throw new ConsoleGatewayError("This custom console engine does not support explicit cyber access programs.", 400);
        session = await host.options.createSession({ scanId: managed.id, refineObjective: false, role: managed.role, autonomyMode: managed.autonomyMode, approvals: settings.approvals, webSearchEnabled: managed.webSearchEnabled, workerPolicy: managed.workerPolicy === undefined ? undefined : structuredClone(managed.workerPolicy), skillDiscoveryOptions, skillAuthoring, skillEditor, workspaceRoot: managed.workspacePath ?? host.projectPath, initialMessages: managed.initialMessages, ...(host.workflowLifecycle ? { workflowLifecycle: host.workflowCallbacks(managed) } : {}), ...callbacks });
      } else if (consoleExecutionProfile(host.options.homeDir) === "smolvm") {
        if (!managed.runtime) { const created = await createWebConsoleRuntime(managed.selection, { allowChatGptPlan: host.options.allowChatGptPlan !== false, ...(managed.requiredProgramConnectionIdentity !== undefined ? { requiredProgramConnectionIdentity: managed.requiredProgramConnectionIdentity } : {}) }); managed.runtime = created.runtime; managed.info = created.info; }
        session = createLocalConsoleSession({
          runtime: managed.runtime, costModel: managed.runtime.resolvedModel(), contextWindowTokens: managed.info?.contextWindowTokens ?? undefined,
          scanId: managed.id, refineObjective: false, role: managed.role, autonomyMode: managed.autonomyMode, approvals: settings.approvals, webSearchEnabled: managed.webSearchEnabled, workerPolicy: managed.workerPolicy === undefined ? undefined : structuredClone(managed.workerPolicy),
          initialMessages: managed.initialMessages, skillDiscoveryOptions, skillAuthoring, skillEditor, workspaceRoot: managed.workspacePath ?? host.projectPath, operatorInstructions: loadOperatorInstructions(managed.workspacePath ?? host.projectPath, host.options.homeDir),
          compaction: { enabled: settings.autoCompaction, thresholdFraction: Number.parseFloat(settings.compactionThreshold) / 100 },
          ...callbacks,
        }, host.options.dbPath, { homeDir: host.options.homeDir, workspaceRoot: managed.workspacePath ?? host.projectPath,
          onExecution: (execution) => { managed.execution = structuredClone(execution); host.emitSession(managed); },
        });
      } else {
        managed.execution = { backend: "local", status: "pending", workspacePath: host.projectPath };
        if (!managed.runtime) { const created = await createWebConsoleRuntime(managed.selection, { allowChatGptPlan: host.options.allowChatGptPlan !== false, ...(managed.requiredProgramConnectionIdentity !== undefined ? { requiredProgramConnectionIdentity: managed.requiredProgramConnectionIdentity } : {}) }); managed.runtime = created.runtime; managed.info = created.info; }
        // The profile's approval row applies to every local path, including the
        // host-console worker: it is part of the config the worker receives, and
        // it bounds the operator decision deadline.
        const profileScope = process.env.ZERO_AGENT_PROFILES?.trim() ? consoleAgentScope(managed.workspacePath ?? host.projectPath) : undefined;
        if (profileScope?.row) managed.approval = profileScope.row.approval;
        const localConfig: Omit<ConsoleSessionConfig, "db"> = {
          runtime: managed.runtime, costModel: managed.runtime.resolvedModel(), contextWindowTokens: managed.info?.contextWindowTokens ?? undefined,
          compaction: { enabled: settings.autoCompaction, thresholdFraction: Number.parseFloat(settings.compactionThreshold) / 100 },
          scanId: managed.id, refineObjective: false, role: managed.role, autonomyMode: managed.autonomyMode, approvals: settings.approvals, webSearchEnabled: managed.webSearchEnabled, workerPolicy: managed.workerPolicy === undefined ? undefined : structuredClone(managed.workerPolicy),
          ...(profileScope?.row ? { approvalPolicy: profileScope.row.approval } : {}),
          initialMessages: managed.initialMessages, skillDiscoveryOptions, skillAuthoring, skillEditor,
          ...(host.workflowLifecycle ? { workflowLifecycle: host.workflowCallbacks(managed) } : {}),
          workspaceRoot: managed.workspacePath ?? host.projectPath,
          operatorInstructions: loadOperatorInstructions(managed.workspacePath ?? host.projectPath, host.options.homeDir),
          agentMessaging: { selfId: "Main", selfRole: "parent", siblingChannelEnabled: settings.allowSubagentPeerMessaging, operatorChannelEnabled: settings.allowSubagentOperatorMessaging, projectPath: managed.workspacePath ?? host.projectPath, homeDir: managed.messagingHome },
          ...callbacks,
        };
        const support = hostConsoleSessionSupport(localConfig);
        if (support.supported) {
          session = createHostConsoleSession({ config: localConfig, dbPath: resolveOsecDbPath(host.options.dbPath),
            launch: hostConsoleLaunch(managed.workspacePath ?? host.projectPath),
            onBus: (name, value) => { if (record(value) && (name === "subagent_lifecycle" || name === "subagent_progress" || name === "subagent_message")) eventBus.emit(name, value as unknown as SubagentLifecyclePayload | SubagentProgressPayload | SubagentMessagePayload); },
            onSnapshot: () => host.emitSession(managed),
          });
        } else {
          let mcpHost: McpToolHost | undefined;
          try {
            mcpHost = connectExtensionMcp(await connectConsoleMcp(managed.workspacePath ?? host.projectPath), managed.workspacePath ?? host.projectPath);
            // The extension host is layered on top of the base host; scope the composed host so
            // default deny also covers extension-declared servers.
            mcpHost = scopeConsoleHost(mcpHost, managed.workspacePath ?? host.projectPath);
            const extensionRuns = connectExtensionRuns(managed.workspacePath ?? host.projectPath);
            session = createLocalConsoleSession({ ...localConfig, ...(mcpHost ? { mcpHost } : {}), ...(extensionRuns ? { extensionRuns } : {}) }, host.options.dbPath);
          } catch (error) { await mcpHost?.closeAll(); throw error; }
        }
      }
      if (host.options.createSession) managed.execution = { backend: "local", status: "pending", workspacePath: host.projectPath };
      // Publish ownership before readiness; this is not permission to send.
      managed.session = session;
      // This cancels only the readiness wait. Reuse still requires actual
      // supervisor termination/resource proof; rejection never means Ready.
      const stopped = Promise.withResolvers<never>();
      managed.rejectInitialization = stopped.reject;
      try { await Promise.race([session.ready, stopped.promise]); }
      finally { if (managed.rejectInitialization === stopped.reject) managed.rejectInitialization = undefined; }
      if (managed.cancellation || managed.forceStopOperation || managed.forceStopBlocked) throw new ConsoleGatewayError("Startup execution is stopping; the original request was not dispatched.", 409);
      if (managed.execution.backend === "local") managed.execution = { ...managed.execution, status: "ready" };
      if (managed.status === "closed") { await session.cleanup(); throw new ConsoleGatewayError("Console thread is closed.", 410); }
      managed.session = session;
      managed.resumePending = false;
      if (managed.status === "failed") managed.status = "ready";
      managed.initialMessages = [];
      return session;
    } catch (error) {
      let cleanupError: unknown;
      let cleanupFailed = false;
      if (session) {
        // A failed ready promise says nothing about OS/resource quiescence.
        // Retain the handle and fail closed unless teardown is confirmed.
        try {
          if (session.forceStop) {
            const proof = await session.forceStop();
            if (!proof.processExited || !proof.resourcesStopped || proof.quarantined) throw new Error(proof.error ?? "Owned startup resource termination was not confirmed");
          }
          await session.cleanup();
        } catch (failure) { cleanupFailed = true; cleanupError = failure; }
      }
      if (cleanupFailed) {
        managed.forceStopBlocked = `Startup cleanup could not confirm all owned resources: ${errorMessage(cleanupError)}`;
        const now = host.now().toISOString();
        managed.cancellation = { phase: "unconfirmed", forceStopAvailable: false, requestedAt: now, deadlineAt: now, message: managed.forceStopBlocked };
        managed.pauseQueue = true; managed.pauseReason = "error";
      } else if (!managed.forceStopOperation && managed.session === session) managed.session = null;
      if (!managed.session) { managed.runtime = null; managed.info = null; }
      const cancelledStartup = !!managed.cancellation && !managed.forceStopOperation && !managed.forceStopBlocked;
      if (cancelledStartup) { managed.executionEpoch++; host.clearCancellation(managed); }
      managed.execution = { ...managed.execution, status: cancelledStartup ? "stopped" : "failed", message: errorMessage(error) };
      if (managed.status !== "closed") {
        managed.status = managed.forceStopBlocked ? "cancelling" : cancelledStartup ? "ready" : "failed";
        host.emit(managed, { type: "error", message: errorMessage(error) }); host.emitSession(managed);
      }
      if (cleanupFailed) host.save(managed);
      throw error instanceof ConsoleGatewayError ? error : new ConsoleGatewayError(errorMessage(error), 409);
    }
  })();
  managed.initialization = initialize;
  try { return await initialize; } finally { if (managed.initialization === initialize) managed.initialization = null; }
}

export function skillAuthoring(host: GatewayHost, managed: ManagedSession): Exclude<NonNullable<ConsoleSessionConfig["skillAuthoring"]>, Function> | undefined {
  const candidate = host.options.skillAuthoring?.(host.skillActor.getStore(), managed.workspacePath ?? host.projectPath ?? process.cwd());
  const adapter = typeof candidate === "function" ? candidate() : candidate;
  if (!adapter || !managed.skillId) return adapter;
  const assertBound = (id: string) => { if (id !== managed.skillId) throw new ConsoleGatewayError("This editor can only edit its bound skill ID.", 400); };
  return {
    read: id => { assertBound(id); return adapter.read(id); },
    create: () => { throw new ConsoleGatewayError("Use copy_skill to preserve the bound skill's supporting files.", 400); },
    update: (id, input) => { assertBound(id); return adapter.update(id, input); },
    copy: async (id, input) => {
      assertBound(id);
      const result = await adapter.copy(id, input);
      const copied = result as { id?: unknown };
      if (!copied || typeof copied.id !== "string" || !copied.id || copied.id === id) throw new ConsoleGatewayError("Skill copy did not return a new skill ID.", 500);
      managed.skillId = copied.id;
      host.save(managed); host.emitSession(managed);
      return result;
    },
  };
}

export function workflowAuthoring(host: GatewayHost, managed: ManagedSession): NonNullable<ConsoleSessionConfig["workflowAuthoring"]> {
  const read = <T>(operation: (store: SecurityWorkflowStore) => T): T => {
    const store = new SecurityWorkflowStore(host.options.dbPath);
    try { return operation(store); } finally { store.close(); }
  };
  return {
    list: () => read(store => {
      if (!managed.workflowId) return store.list();
      const workflow = store.get(managed.workflowId);
      return workflow ? [workflow] : [];
    }),
    save: input => read(store => {
      if (managed.workflowId) {
        if (input.id !== managed.workflowId) throw new ConsoleGatewayError("This editor can only save its bound automation ID.", 400);
        if (typeof input.revision !== "number" || !Number.isSafeInteger(input.revision) || input.revision < 1) throw new ConsoleGatewayError("Editing requires the current automation revision.", 409);
        const current = store.get(managed.workflowId);
        if (!current) throw new ConsoleGatewayError("Automation definition was not found.", 404);
        if (input.revision !== current.revision) throw new ConsoleGatewayError("Automation changed. Reload before saving.", 409);
      }
      return store.save(input);
    }),
    ...(managed.workflowId ? { editor: { id: managed.workflowId, read: () => read(store => store.get(managed.workflowId!)) ?? undefined } } : {}),
  };
}

export function subscribeBus(host: GatewayHost, managed: ManagedSession): void {
  if (managed.busUnsubscribe) return;
  managed.busUnsubscribe = eventBus.subscribe({ emit: (type, payload) => {
    if (managed.status === "closed" || !record(payload)) return;
    if (type === "peer_message") {
      // Mailbox events carry peer IDs, not scan IDs. Bind the sender to this
      // session's live ownership map before permitting an automatic wake.
      if (payload.to !== "Main" || typeof payload.from !== "string" || !managed.workers.has(payload.from) || typeof payload.id !== "string" || managed.execution.backend !== "local") return;
      (managed.pendingWorkerMessages ??= new Set()).add(payload.id);
      void host.processIdleWork(managed);
      return;
    }
    const parent = payload.parent_scan_id; const producer = payload.scan_id ?? payload.scanId;
    if (typeof parent === "string") { if (!managed.ownedIds.has(parent)) return; }
    else if (typeof producer !== "string" || !managed.ownedIds.has(producer)) return;
    if (typeof producer === "string" && !managed.ownedIds.has(producer)) return;
    if (["subagent_lifecycle", "subagent_progress", "subagent_message"].includes(type)) {
      const id = payload.agent_id; if (typeof id !== "string" || typeof parent !== "string") return;
      let worker = managed.workers.get(id);
      if (!worker) { worker = { id, parentId: parent, name: typeof payload.name === "string" ? payload.name : "Worker", status: "queued", task: typeof payload.task === "string" ? payload.task : "", transcript: [] }; managed.workers.set(id, worker); managed.ownedIds.add(id); (managed.workerAuthors ??= new Map()).set(id, host.skillActor.getStore()); }
      worker.telemetry = { ...worker.telemetry, ...(json(payload) as Record<string, ConsoleJsonValue>) };
      if (type === "subagent_lifecycle") {
        if (typeof payload.status === "string" && ["queued", "running", "parked", "completed", "failed", "stopped"].includes(payload.status)) worker.status = payload.status as ConsoleWorker["status"];
        for (const [source, key] of [["name", "name"], ["task", "task"], ["summary", "summary"], ["error", "error"], ["model", "model"], ["role", "role"]] as const) if (typeof payload[source] === "string") worker[key] = payload[source];
        const cancelled = payload.status === "stopped" || payload.error_name === "AbortError" || payload.error === "This operation was aborted" || payload.error === "AbortError: This operation was aborted";
        if (cancelled) { worker.status = "stopped"; delete worker.error; }
        if (!cancelled && (worker.summary || worker.error)) {
          const final = worker.error ?? worker.summary!;
          if (!worker.transcript.some((entry) => entry.assistant === final)) worker.transcript.push({ turn: typeof payload.turns === "number" ? payload.turns : worker.transcript.length + 1, ts: host.now().getTime(), assistant: final });
        }
      } else if (type === "subagent_message" && typeof payload.turn === "number" && typeof payload.ts === "number") {
        const index = worker.transcript.findIndex((entry) => entry.turn === payload.turn);
        if (index >= 0 && !worker.transcript[index]!.partial && payload.partial) return;
        const entry = { turn: payload.turn, ts: payload.ts, ...(typeof payload.assistant === "string" ? { assistant: payload.assistant } : {}), ...(typeof payload.reasoning_summary === "string" ? { reasoning_summary: payload.reasoning_summary } : {}), ...(typeof payload.partial === "boolean" ? { partial: payload.partial } : {}), ...(Array.isArray(payload.tools) ? { tools: payload.tools.flatMap((tool) => {
          if (!record(tool) || !record(tool.call) || typeof tool.call.name !== "string" || !record(tool.call.arguments) || typeof tool.callIndex !== "number") return [];
          return [{ callIndex: tool.callIndex, call: host.withCallId(tool.call as unknown as ToolCall), result: json(tool.result), ...(typeof tool.running === "boolean" ? { running: tool.running } : {}) }];
        }) } : {}) };
        if (index >= 0) worker.transcript[index] = entry; else worker.transcript.push(entry);
      }
      host.emitWorker(managed, worker, type === "subagent_progress" ? undefined : typeof payload.turn === "number" ? payload.turn : worker.transcript.at(-1)?.turn);
    } else if (type === "session_objective" && producer === managed.id && typeof payload.objective === "string") {
      managed.objective = payload.objective; host.emit(managed, { type: "state", objective: managed.objective, todos: structuredClone(managed.todos) });
    } else if (type === "todos" && producer === managed.id && Array.isArray(payload.todos)) {
      const todos = payload.todos.flatMap((todo) => record(todo) && typeof todo.id === "string" && typeof todo.content === "string" && typeof todo.status === "string" ? [{ id: todo.id, content: todo.content, status: todo.status, ...(typeof todo.group === "string" ? { group: todo.group } : {}) }] : []);
      managed.todos = { todos, done: typeof payload.done === "number" ? payload.done : todos.filter((todo) => todo.status === "completed").length, total: todos.length, line: typeof payload.line === "string" ? payload.line : "", revision: typeof payload.revision === "number" ? payload.revision : 0 };
      host.emit(managed, { type: "state", objective: managed.objective, todos: structuredClone(managed.todos) });
    }
  } });
}
