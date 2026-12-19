
import { type WorkspaceIdentity } from "./workspace-identity.js";
import { type WorkflowHttpMethod } from "../workflow-execution-policy.js";
import { SubagentLifecyclePayload } from "../events/bus.js";
import { ToolHealthRecordInput } from "./tool-health.js";
import { drainInbox, newMessageId, sendMessage, type HubMessage } from "../hub/mailbox.js";
import { BackgroundAgentQueue } from "./background-agent-queue.js";
import { MAX_DRAINS_PER_TURN, clampOutboundBody, decideAddressing, renderInboundBatch, type MessagingRuntime } from "./agent-messaging.js";
import { SUBAGENT_PEER_PAGE_SIZE, sanitizeSubagentNote, REPORT_STATUS_TOOL, messagingRuntimeOf, buildSendMessageTool, CHECK_MESSAGES_TOOL, type SubagentLifecycleBase, type SubagentDeps } from "./tools/subagents.js";
import { CHILD_LOCAL_DISPATCH } from "./tools/subagents.js";
import { PRIMARY_AGENT_NAME } from "../hub/name-generator.js";
import { captureWorkspaceIdentity } from "./workspace-identity.js";
import { filterWorkflowAgentTools, isWorkflowAgentToolAllowed, type WorkerPolicy, snapshotWorkerPolicy } from "../workflow-execution-policy.js";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join as joinPath } from "node:path";
import { AsyncLocalStorage } from "node:async_hooks";
import type { Finding } from "../shared/index.js";
import { FindingHookRegistry, findingPersistence, type FindingHook } from "./finding-hooks.js";
import { builtinFindingHooks } from "./finding-hooks/index.js";
import type { ToolDefinition, ToolCall, ToolResult, ToolContext } from "./types.js";
import type { NativeRuntime } from "../runtime/types.js";
import { runBeforeCommand } from "./before-command.js";
import { hookInputForTool } from "./command-hook.js";
import { classifyToolRisk } from "./destructive-classifier.js";
import { buildAuthHeaders } from "./prompts.js";
import { formatTruncated } from "./output-truncation.js";
import { redactValue } from "../redaction/index.js";
import type { osecDB } from "../storage/index.js";
import { features as featureFlags } from "../config/features.js";
import { sanitizedEnv } from "../shared/sanitized-env.js";
import { packToolNames, resolvePacks } from "./toolset.js";
import { listSkillSummaries, getSkillById, matchTriggers, loadSkillRegistry } from "./skills/index.js";
import type { SkillDefinition } from "./skills/index.js";
import { loadSkillBundleFromManifest } from "./skills/markdown-bundle.js";
import { discoverAgentSkills, isAgentSkillAllowed, loadAgentSkill, resolveAgentSkillName } from "./skills/agent-skills.js";
import { eventBus } from "../events/bus.js";
import { ToolHealthTracker } from "./tool-health.js";
import type { ToolHealthSummary } from "./tool-health.js";
import { AuditWorkerTree } from "./worker-tree.js";
import { MCP_TOOL_PREFIX } from "./mcp-adapt.js";
import { LIST_TOOLS_NAME, LOAD_TOOL_NAME, formatToolCatalog, formatLoadResult } from "./deferred-tools.js";
import { TOOL_DEFINITIONS } from "./tools/index.js";
import { TOOL_DISPATCH } from "./tools/dispatch.js";
import { runCodeIndexTool } from "./tools/code-index.js";
import { type ToolExecutorCheckpoint } from "./tools/agent-args.js";
import { resolveBashWallclockCeilingMs, runBashWithWallclock } from "./tools/exec-helpers.js";
import { parseVerificationSpecArg } from "./tools/verification.js";
import { mcpHostOf, deferredToolsOf, packToolsOf } from "./tools/context-hosts.js";
import { emptyFindingSubmissionError, validateFindingSubmission, buildFinding, annotateFindingSource, attachPocSteps, attachFindingMetadata, dedupeFinding, verifyFindingSource, persistFinding } from "./tools/finding-save.js";
import { updateFinding } from "./tools/finding-update.js";
import { strReplace } from "./tools/str-replace.js";
import { webSearch } from "./tools/web-search-exec.js";
import { askOperator } from "./tools/ask-operator-exec.js";
import { createSubagentHost, type SubagentOps } from "./tools/subagent-host.js";

// ── Tool registry (0#611) ──
// The per-tool ToolDefinition objects now live in per-domain modules under
// ./tools/ and are assembled — in canonical order — by the ./tools/index.ts
// barrel. They are re-exported here so every existing importer of
// `./tools.js` (agent/index.ts, native-loop, egats, racing, agentic-scanner,
// the test suites) keeps resolving them, and so getToolsForRole /
// ToolExecutor below see them as local bindings. Splitting the old 600-line
// literal lets parallel feature PRs touch disjoint domain files instead of
// serializing on one merge-conflict chokepoint.

export {
  TOOL_DEFINITIONS,
};

// Tool-name → handler-method-name routing table (0#614), assembled from
// per-domain `*Dispatch` maps. `ToolExecutor._dispatch` resolves the handler
// off the instance by this name, replacing the hand-written switch so adding a
// tool no longer edits a shared dispatch chokepoint.

export { sanitizedEnv } from "../shared/sanitized-env.js";

// ── Public API moved to ./tools/*.ts (re-exported unchanged) ──
export { MIN_OPERATOR_QUESTIONS, MAX_OPERATOR_QUESTIONS, MIN_OPERATOR_OPTIONS, MAX_OPERATOR_OPTIONS, buildOperatorQuestionRequest, toolExecutorCheckpointSchema } from "./tools/agent-args.js";
export { parseVerificationSpecArg, autoVerificationSpec, parsePocStepsArg, parseEvidencePathsArg, buildValidationFailureResult } from "./tools/verification.js";
export type { OperatorQuestionBuildResult, ToolExecutorCheckpoint } from "./tools/agent-args.js";
export { sanitizeSubagentNote, buildSendMessageTool, buildSiblingMessagingBatch, buildSubagentProgress, buildSubagentMessage } from "./tools/subagents.js";


// ── Tool Executor ──

export class ToolExecutor {
  private db: osecDB | null;
  private ctx: ToolContext;
  private readonly _credentialTarget: string;
  private readonly _workerTree: AuditWorkerTree;
  private readonly _ownsWorkerTree: boolean;
  /**
   * Lazily loaded cloud audit-skill bundle from ZERO_AUDIT_SKILLS_MANIFEST.
   * null = env not set (no cloud skills); Map = already loaded and cached.
   * Populated on first loadSkill call that finds the env var.
   */
  private _cloudSkillBundle: Map<string, SkillDefinition> | null | undefined;

  /** Post-persist finding hooks (executed PoC, loot, ...). A hook failure is recorded and never fails the save. */
  private readonly findingHooks = new FindingHookRegistry((hook, error) => this.recordToolHealth({
    tool: "finding", category: "error", message: `finding hook ${hook.id} failed: ${error instanceof Error ? error.message : String(error)}`,
  }));

  /** Register an extra post-persist finding hook on this executor (feature wiring and tests). */
  registerFindingHook(hook: FindingHook): void {
    this.findingHooks.register(hook);
  }

  private readonly _executionContext = new AsyncLocalStorage<{ correlationId?: string; signal?: AbortSignal; assertAuthority?: () => void }>();
  private get _correlationId(): string | null {
    return this._executionContext.getStore()?.correlationId ?? null;
  }

  /**
   * Id factory for tool-minted correlation ids (currently the `ask_operator`
   * request id). Injectable so tests get deterministic ids; defaults to
   * `randomUUID`. Mirrors the injectable-factory pattern the pure builders use.
   */
  private _idFactory: () => string;

  /**
   * Tool-health recorder (0#tool-reliability). Uses the shared tracker on
   * the ToolContext when the caller wired one (so the run summary sees the same
   * events), else a private per-executor tracker so recording is always safe.
   * Either way, new distinct events fan out on the event bus as `tool_health`.
   */
  private _toolHealth: ToolHealthTracker;

  /** Search policy changes require quiescent children so their inherited policy stays consistent. */
  configureWebSearch(enabled: boolean): void {
    if (this._workerTree.hasLiveWorkers()) throw new Error("Finish active agents before changing web search.");
    this.ctx.webSearchEnabled = enabled;
  }

  private checkedWorkerPolicy(policy: WorkerPolicy | undefined): WorkerPolicy | undefined {
    const snapshot = snapshotWorkerPolicy(policy);
    for (const name of snapshot?.allowedTools ?? []) {
      if (!Object.hasOwn(TOOL_DEFINITIONS, name)) {
        throw new Error(`Worker policy contains unknown tool "${name}"`);
      }
    }
    return snapshot;
  }

  /** Host configuration only: no model tool exposes this setter. */
  configureWorkerPolicy(policy: WorkerPolicy | undefined): void {
    if (this._workerTree.hasLiveWorkers()) throw new Error("Finish active agents before changing the worker policy.");
    this.ctx.workerPolicy = this.checkedWorkerPolicy(policy);
  }

  /** Called only after explicit operator folder approval while the engine is idle. */
  configureWorkspace(path: string): void {
    this.ctx.scopePath = path;
    this.ctx.workspaceRoot = path;
    this._workspaceIdentity = captureWorkspaceIdentity(path);
  }

  constructor(
    ctx: ToolContext,
    db: osecDB | null = null,
    idFactory: () => string = () => randomUUID(),
    childRuntimeFactory?: NativeRuntime["forkForSubagent"],
    initialCheckpoint?: ToolExecutorCheckpoint,
  ) {
    this.ctx = ctx;
    this.ctx.workerPolicy = this.checkedWorkerPolicy(ctx.workerPolicy);
    this._credentialTarget = initialCheckpoint?.credentialTarget ?? ctx.target;
    this._assignedAgentNames = new Set(initialCheckpoint?.assignedAgentNames ?? [PRIMARY_AGENT_NAME]);
    this._childRuntimeFactory = childRuntimeFactory;
    this._workspaceIdentity = ctx.workspaceIdentity ?? captureWorkspaceIdentity(ctx.scopePath);
    this.db = db;
    this._idFactory = idFactory;
    if (initialCheckpoint) {
      this._msgDrainTurn = initialCheckpoint.msgDrainTurn;
      this._msgDrainCount = initialCheckpoint.msgDrainCount;
    }
    this.findingHooks.registerAll(builtinFindingHooks);
    this._workerTree = ctx.workerTree ?? new AuditWorkerTree(ctx.scanId);
    this._ownsWorkerTree = ctx.workerTree === undefined;
    this._workerFindings = ctx.workerTree ? (ctx.workerFindings ?? ctx.findings) : ctx.findings;
    this._toolHealth =
      ctx.toolHealth ??
      new ToolHealthTracker({
        seed: initialCheckpoint?.toolHealth,
        emit: (event) => {
          eventBus.emit("tool_health", {
            tool: event.tool,
            category: event.category,
            message: event.message,
            ...(event.remedy ? { remedy: event.remedy } : {}),
            count: event.count,
          });
        },
      });
  }

  // ── Checkpoint export (engine replacement boundary) ──────────────────

  /**
   * Produce a defensively-copied snapshot of this executor's memory state,
   * suitable for JSON-serialization and later restoration into a new executor
   * via the fifth constructor argument.
   *
   * **Explicitly excluded** (live resources drained by the caller / old engine):
   *   - `_workerTree` / `_ownsWorkerTree` / `_workerFindings` (worker subprocesses)
   *   - `_executionContext` (AsyncLocalStorage — per-execution, not per-session)
   *   - `db` / `ctx` (caller-provided, re-passed to the new constructor)
   *   - `_idFactory` / `_childRuntimeFactory` (caller-provided, re-passed)
   *
   * The returned data is a plain struct — Set/Map fields are flattened to
   * JSON-safe arrays. Callers should pass it through
   * `toolExecutorCheckpointSchema` for structural validation.
   */
  exportCheckpoint(): ToolExecutorCheckpoint {
    // Background agents/workers can mutate findings, authority memory, and
    // identifier state after the snapshot is taken but before the old engine
    // retires. Reject the checkpoint while owned workers are still live so
    // callers (turn-engine) wait for worker completion or operator intervention
    // before the handoff. Borrowed trees (owned by a parent executor) are not
    // checked — the parent is responsible for its own liveness gate.
    if (this._ownsWorkerTree && this._workerTree.hasLiveWorkers()) {
      throw new Error(
        "Cannot export checkpoint while owned background agents are still running. " +
        "Wait for workers to complete or stop them before the engine replacement.",
      );
    }
    return {
      credentialTarget: this._credentialTarget,
      assignedAgentNames: [...this._assignedAgentNames],
      msgDrainTurn: this._msgDrainTurn,
      msgDrainCount: this._msgDrainCount,
      toolHealth: this._toolHealth.list().map(event => ({ ...event })),
    };
  }

  /**
   * Concise roll-up of tool-health events recorded by this executor, for the
   * per-run "N tool issues" line and the CLI /doctor path.
   */
  toolHealthSummary(): ToolHealthSummary {
    return this._toolHealth.summary();
  }

  private usesTargetIdentity(url: string): boolean {
    try {
      return new URL(url, this._credentialTarget).origin === new URL(this._credentialTarget).origin;
    } catch {
      return false;
    }
  }

  /**
   * Build environment variables for auth credentials, making them available
   * to shell commands (curl, python3, etc.) via $AUTH_HEADER / $AUTH_VALUE.
   */
  private buildAuthEnvVars(): Record<string, string> {
    const auth = this.ctx.authConfig;
    if (!auth || !this.usesTargetIdentity(this.ctx.target)) return {};

    const headers = buildAuthHeaders(auth);
    const entries = Object.entries(headers);
    if (entries.length === 0) return {};

    const [headerName, headerValue] = entries[0];
    return {
      AUTH_HEADER: headerName,
      AUTH_VALUE: headerValue,
      // Convenience: full curl-style header flag
      AUTH_CURL_FLAG: `-H '${headerName}: ${headerValue}'`,
    };
  }

  /** Private per-executor folder for full bash output that was cut for the model; removed in cleanup(). */
  private _bashSpillDir: string | undefined;
  private _bashSpillCount = 0;

  /** Save the full output of a truncated bash result and return its path; undefined when it cannot be written. */
  private spillBashOutput(full: string): string | undefined {
    try {
      this._bashSpillDir ??= mkdtempSync(joinPath(tmpdir(), "0-bash-"));
      const file = joinPath(this._bashSpillDir, `output-${++this._bashSpillCount}.txt`);
      writeFileSync(file, full, { mode: 0o600 });
      return file;
    } catch { return undefined; }
  }

  private removeBashSpillDir(): void {
    const dir = this._bashSpillDir;
    this._bashSpillDir = undefined;
    if (dir) { try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } }
  }

  /** Stop an owned subtree; completion means all worker cleanup has drained. */
  async stopPersistentAgent(agentId: string): Promise<boolean> {
    return this._workerTree.stop(agentId, this.ctx.scanId);
  }

  /** Stop owned workers while retaining the conversation and root executor. */
  async stopPersistentAgents(): Promise<void> {
    await this._workerTree.stopAll(this.ctx.scanId);
  }

  /** Clean up background workers and processes. Call when the agent loop ends. */
  async cleanup(): Promise<void> {
    this.removeBashSpillDir();
    if (this._ownsWorkerTree) await this._workerTree.close();
  }

  /**
   * Dispatch one tool call.
   *
   * `opts.correlationId` is the action-level join key minted by the agent loop
   * (see `agent/action-log.ts`); it is stamped onto any `tool_artifact` this
   * call persists. Restored (not just cleared) on exit so a nested dispatch
   * can't strand a stale id.
   */
  async execute(call: ToolCall, opts?: { correlationId?: string; signal?: AbortSignal; assertAuthority?: () => void; preapproved?: boolean }): Promise<ToolResult> {
    const inherited = this._executionContext.getStore();
    const signal = opts?.signal ?? inherited?.signal;
    const ownAuthority = opts?.assertAuthority;
    const inheritedAuthority = inherited?.assertAuthority;
    const assertAuthority = ownAuthority && inheritedAuthority && ownAuthority !== inheritedAuthority
      ? () => { inheritedAuthority(); ownAuthority(); }
      : ownAuthority ?? inheritedAuthority;
    return this._executionContext.run({ correlationId: opts?.correlationId, signal, assertAuthority }, async () => {
    try {
      signal?.throwIfAborted();
      assertAuthority?.();
      if (call.name === "web_search" && this.ctx.webSearchEnabled === false) return { success: false, output: null, error: "Web search is disabled for this chat." };
      if (!isWorkflowAgentToolAllowed(call.name)) return { success: false, output: null, error: `Tool "${call.name}" is not allowed in this workflow phase` };
      if (this.ctx.workerTree && this.ctx.delegationTools &&
          !this.ctx.delegationTools.some(tool => tool.name === call.name)) {
        return { success: false, output: null, error: `Tool "${call.name}" is not available to this delegated agent` };
      }
      signal?.throwIfAborted();
      assertAuthority?.();

      const gated = await this._beforeCommandGate(call, opts?.preapproved);
      if (gated) return gated;

      if (call.name === "bash" || call.name === "str_replace") this._workerTree.recordLocalEffect(this.ctx.scanId, call.name);
      return await this._dispatch(call);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, output: null, error: msg };
    }
    });
  }

  /**
   * The single `beforeCommand` decision point for the engine path. Every executing tool (see agent/command-hook.ts)
   * passes through here before its handler runs, including repository acquisition (a bash command) and tools that a
   * delegated agent calls. Enforces both `deny` decisions and `ask` decisions unless the caller already cleared the
   * console session approval gate (`preapproved`).
   */
  private async _beforeCommandGate(call: ToolCall, preapproved = false): Promise<ToolResult | null> {
    const input = hookInputForTool(call.name, (call.arguments ?? {}) as Record<string, unknown>, {
      cwd: this.ctx.scopePath ?? this.ctx.workspaceRoot ?? process.cwd(),
      thread: {
        id: this.ctx.scanId,
        ...(this.ctx.approvals !== undefined ? { approvals: this.ctx.approvals } : {}),
      },
    });
    if (!input) return null;
    const outcome = await runBeforeCommand(input);
    if (outcome.decision === "deny") {
      return { success: false, output: null, error: `${call.name} refused: ${outcome.reason}` };
    }
    if (outcome.decision === "ask" && !preapproved) {
      const approveTool = this.ctx.approveTool;
      if (!approveTool) {
        return {
          success: false,
          output: null,
          error: `${call.name} refused: ${outcome.reason} and no operator approval channel is configured`,
        };
      }
      const risk = classifyToolRisk(call);
      const approved = await approveTool(call, risk);
      if (!approved) {
        return {
          success: false,
          output: null,
          error: `${call.name} refused: not approved by the operator (${outcome.reason})`,
        };
      }
    }
    return null;
  }

  private async _dispatch(call: ToolCall): Promise<ToolResult> {
    try {
      // Resolve the handler off this instance by name. TOOL_DISPATCH (assembled
      // from the per-domain `*Dispatch` maps in tools/) is the single seam where
      // a tool name meets its still-private handler method; the cast is
      // contained here and guarded by tools/dispatch.test.ts, which pins the
      // full routing and asserts every name resolves to a real method. An
      // unmapped (or, defensively, unresolvable) name returns the same
      // "Unknown tool" result the previous switch's default did.
      // Child-only routes (e.g. `report_status`) are resolved FIRST, off the
      // local map, because they are intentionally absent from the global
      // TOOL_DISPATCH barrel that tools/dispatch.test.ts pins against the
      // registry. They still resolve to a real private method below.
      const methodName = CHILD_LOCAL_DISPATCH[call.name] ?? TOOL_DISPATCH[call.name];
      const handler = methodName
        ? (this as unknown as Record<
            string,
            (args: Record<string, unknown>) => ToolResult | Promise<ToolResult>
          >)[methodName]
        : undefined;
      if (typeof handler !== "function") {
        // Not a built-in: it may be a deferred-tool control call (list_tools /
        // load_tool — progressive disclosure over a high-cardinality catalog).
        const deferred = this._dispatchDeferredControl(call);
        if (deferred) return deferred;
        // Or a tool from a connected MCP server. The `mcp__<server>__<tool>`
        // host connects and forwards the result without rewriting its content.
        if (call.name.startsWith(MCP_TOOL_PREFIX)) {
          const host = mcpHostOf(this.ctx);
          const signal = this._executionContext.getStore()?.signal;
          if (host) return await host.callTool(call.name, (call.arguments ?? {}) as Record<string, unknown>, signal ? { signal } : undefined);
        }
        return { success: false, output: null, error: `Unknown tool: ${call.name}` };
      }
      return await handler.call(this, call.arguments);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, output: null, error: msg };
    }
  }

  /**
   * Resolve the two deferred-tool control calls (`list_tools` / `load_tool`)
   * against the session's {@link DeferredToolRegistry}. Returns null when this
   * is not a control call or no registry is wired (so the caller falls through
   * to extension/MCP dispatch or "Unknown tool"). `load_tool` mutates the loaded
   * set; the change is picked up by the next turn's tool-set refresh, so a loaded
   * tool becomes callable on the following turn — never mid-round.
   */
  private _dispatchDeferredControl(call: ToolCall): ToolResult | null {
    if (call.name !== LIST_TOOLS_NAME && call.name !== LOAD_TOOL_NAME) return null;
    const registry = deferredToolsOf(this.ctx);
    if (!registry) return null;
    const args = (call.arguments ?? {}) as Record<string, unknown>;
    if (call.name === LIST_TOOLS_NAME) {
      const query = typeof args.query === "string" ? args.query : undefined;
      return { success: true, output: formatToolCatalog(registry.catalogEntries(query), query) };
    }
    // load_tool: names must be a string array (validate, then act).
    const raw = args.names;
    const names = Array.isArray(raw) ? raw.filter((n): n is string => typeof n === "string") : [];
    if (names.length === 0) {
      return {
        success: false,
        output: null,
        error: "load_tool requires a non-empty `names` array of exact tool names (see list_tools).",
      };
    }
    return { success: true, output: formatLoadResult(registry.load(names)) };
  }

  /** `finding`: no `id` saves a new finding; an `id` updates that finding's status. */
  private async findingTool(args: Record<string, unknown>): Promise<ToolResult> {
    if (typeof args.id === "string" && args.id.trim()) {
      return this.updateFinding({ finding_id: args.id.trim(), status: args.status, reason: args.reason });
    }
    if (typeof args.title !== "string" || !args.title.trim()) {
      return { success: false, output: null, error: "finding: to save a new finding provide at least title (and severity, category, evidence_request, evidence_response); to update one provide id and status" };
    }
    return this.saveFinding(args);
  }

  /**
   * Persist a tool call's request/response as a first-class run artifact via
   * the event pipeline.
   *
   * Stamps the in-flight `correlationId` (when the caller supplied one) so the
   * artifact joins exactly to its `tool_calls` entry — the artifact carries the
   * real URL / method / command, the entry carries the wall clock.
   */
  private persistToolArtifact(toolName: string, data: Record<string, unknown>): void {
    if (!this.db) return;
    try {
      this.db.logEvent({
        scanId: this.ctx.scanId,
        stage: "attack",
        eventType: "tool_artifact",
        payload: {
          ...redactValue({
            tool: toolName,
            ...(this._correlationId ? { correlationId: this._correlationId } : {}),
            ...data,
          }),
        },
        timestamp: Date.now(),
      });
    } catch {
      // Non-critical — don't fail the tool call if artifact persistence fails
    }
  }

  private async shellExec(args: Record<string, unknown>): Promise<ToolResult> {
    let command = (args.command as string)?.trim();
    if (!command) {
      return { success: false, output: null, error: "Command is required" };
    }
    // Per-call requested timeout (caller arg) is clamped against the wallclock
    // ceiling. Even if the caller asks for a longer one, we never exceed the
    // ceiling — a runaway subprocess (e.g. python3 requests.post with no
    // timeout) must not be able to wedge the agent indefinitely.
    const ceilingMs = resolveBashWallclockCeilingMs();
    const requestedMs = Math.max(1, ((args.timeout as number) ?? 30) * 1000);
    const timeoutMs = Math.min(requestedMs, ceilingMs);

    // A script of an enabled, approved extension gets its declared and approved variables (a connector's stored token
    // included) and nothing else; the value never comes back (see runBashWithWallclock `redact`).
    const cwd = this.ctx.scopePath ?? this.ctx.workspaceRoot;
    const extensionRun = this.ctx.extensionRuns?.prepare(command, { cwd });
    if (extensionRun && !extensionRun.ok) return { success: false, output: null, error: `bash refused: ${extensionRun.error}` };
    const env = extensionRun
      ? extensionRun.env
      : { ...sanitizedEnv(), TARGET: this.ctx.target, ...this.buildAuthEnvVars() };

    // The command the OPERATOR asked for (the value may have been rewritten by
    // auth-header injection above; the card shows the model's original intent).
    const displayCommand = (args.command as string).trim();
    const startedAt = Date.now();
    let outcome;
    try {
      outcome = await runBashWithWallclock(command, {
        timeoutMs, ceilingMs, env, cwd: extensionRun?.spawn?.cwd ?? cwd, signal: this._executionContext.getStore()?.signal,
        ...(extensionRun?.secrets.length ? { redact: extensionRun.secrets } : {}),
        ...(extensionRun?.spawn ? { spawn: extensionRun.spawn } : {}),
      });
    } finally { extensionRun?.cleanup?.(); }
    const durationMs = Date.now() - startedAt;
    const sandboxStatus = extensionRun?.status;

    if (outcome.kind === "timeout") {
      this.persistToolArtifact("bash", {
        command: command.slice(0, 500),
        output: outcome.partial.slice(0, 2_000),
        timedOut: true,
        timeoutMs,
      });
      const partial = formatTruncated(outcome.partial);
      return {
        success: false,
        output: null,
        error: `bash tool timed out after ${Math.round(timeoutMs / 1000)}s (ZERO_BASH_TIMEOUT_MS=${ceilingMs})${sandboxStatus ? ` [${sandboxStatus}]` : ""}\n[killed after ${Math.round(timeoutMs / 1000)}s timeout]`,
        // Display-only card sidecar (never seen by the model): the partial
        // output plus the wall clock, so a timed-out run still renders a card.
        meta: {
          kind: "command",
          command: displayCommand,
          exitCode: null,
          durationMs,
          timeoutMs,
          timedOut: true,
          stdout: partial,
        },
      };
    }

    if (outcome.kind === "error") {
      return {
        success: false,
        output: null,
        error: outcome.message.slice(0, 2_000),
        meta: {
          kind: "command",
          command: displayCommand,
          exitCode: null,
          durationMs,
          timeoutMs,
          timedOut: false,
          stdout: "",
        },
      };
    }

    // Middle-out under the shared tool-output policy. The old head-only
    // 10,000-CHAR slice dropped the tail of every long run — and for a scanner
    // the tail is the verdict (exit status, sanitizer summary, final error).
    const rawCombined = formatTruncated(outcome.combined, { spill: (full) => this.spillBashOutput(full) });
    // The last line always states how the command ended, so a failing command is
    // never read as bare success (many tools exit non-zero yet still print output).
    const exitLine = `[exit ${outcome.exitCode}, ${(durationMs / 1000).toFixed(1)}s]`;
    const display = sandboxStatus ? `[${sandboxStatus}]\n${rawCombined}` : rawCombined;
    const combined = `${display}${display && !display.endsWith("\n") ? "\n" : ""}${exitLine}`;

    // Many pentesting tools exit non-zero on findings — if we got output,
    // surface it as success regardless of exit code (preserves prior behaviour).
    const commandMeta = {
      kind: "command" as const,
      command: displayCommand,
      exitCode: outcome.exitCode,
      durationMs,
      timeoutMs,
      timedOut: false,
      stdout: display, // the card shows the output; the exit status has its own field
    };
    if (outcome.exitCode === 0 || rawCombined.length > 0) {
      this.persistToolArtifact("bash", {
        command: command.slice(0, 500),
        output: combined.slice(0, 2_000),
        ...(outcome.exitCode !== 0 ? { exitCode: outcome.exitCode } : {}),
      });
      return { success: true, output: combined, meta: commandMeta };
    }

    return {
      success: false,
      output: null,
      error: `bash exited with code ${outcome.exitCode}${sandboxStatus ? ` [${sandboxStatus}]` : ""}`,
      meta: commandMeta,
    };
  }

  private async saveFinding(args: Record<string, unknown>): Promise<ToolResult> {
    const emptySubmission = emptyFindingSubmissionError(args);
    if (emptySubmission) return emptySubmission;

    const validated = validateFindingSubmission(args, this.ctx);
    if ("success" in validated) return validated;
    const { sourcePath, fixExplanation, draft } = validated;

    const finding = buildFinding(args);

    const annotationError = annotateFindingSource(args, this.ctx, finding, sourcePath, fixExplanation);
    if (annotationError) return annotationError;

    attachPocSteps(args, finding);


    // 0#193 — optional machine-executable verification spec. Same
    // wire-shape tolerance as poc_steps (object OR JSON string OR garbage).
    // When parseable, attach the contract for later replay and source-fix
    // workflows. A unique finding saved in a scoped source workspace also
    // receives a bounded code-only check below; behavior remains unexecuted.
    const verificationSpec = parseVerificationSpecArg(args.verification_spec);
    if (verificationSpec) {
      finding.verificationSpec = verificationSpec;
    }

    const metadataError = attachFindingMetadata(args, finding, draft);
    if (metadataError) return metadataError;

    const duplicate = dedupeFinding(finding, this.ctx, this.db);
    if (duplicate) return duplicate;

    await verifyFindingSource(finding, verificationSpec, this.ctx);

    const persistError = persistFinding(finding, this.ctx, this.db);
    if (persistError) return persistError;
    this.ctx.findings.push(finding);

    await this.findingHooks.run("saved", {
      finding, args, persisted: findingPersistence(this.ctx, this.db), ctx: this.ctx, db: this.db,
      ...(this._executionContext.getStore()?.signal ? { signal: this._executionContext.getStore()!.signal } : {}),
    });

    return { success: true, output: { findingId: finding.id, message: "Finding saved" } };
  }

  private updateFinding(args: Record<string, unknown>): ToolResult {
    return updateFinding(args, this.ctx, this.db);
  }

  private strReplace(args: Record<string, unknown>): ToolResult {
    return strReplace(args, this.ctx, this._workerTree);
  }

  private async webSearch(args: Record<string, unknown>): Promise<ToolResult> {
    return webSearch(args, this.ctx, this._executionContext.getStore());
  }

  private ensureCloudSkillBundle(): Map<string, SkillDefinition> | null {
    // undefined = not yet checked; null = env unset; Map = loaded
    if (this._cloudSkillBundle !== undefined) return this._cloudSkillBundle;
    const manifestPath = process.env["ZERO_AUDIT_SKILLS_MANIFEST"];
    if (!manifestPath) {
      this._cloudSkillBundle = null;
      return null;
    }
    this._cloudSkillBundle = loadSkillBundleFromManifest(manifestPath);
    return this._cloudSkillBundle;
  }

  /** Per-run allow-list (Sentinels). Absent means unrestricted. */
  private skillAllowed(id: string): boolean {
    return isAgentSkillAllowed(typeof this.ctx.skillDiscoveryOptions === "function" ? this.ctx.skillDiscoveryOptions() : this.ctx.skillDiscoveryOptions, id);
  }

  private listSkills(args: Record<string, unknown>): ToolResult {
    const tag = typeof args.tag === "string" ? args.tag : undefined;
    const summaries = listSkillSummaries({ tag, role: this.ctx.role }).filter((summary) => this.skillAllowed(summary.id));
    const discovered = discoverAgentSkills({
      projectRoot: this.ctx.workspaceRoot ?? this.ctx.scopePath,
      ...(typeof this.ctx.skillDiscoveryOptions === "function" ? this.ctx.skillDiscoveryOptions() : this.ctx.skillDiscoveryOptions),
    });
    const folderSummaries = discovered.skills.filter((skill) => !tag || skill.tags.includes(tag)).map((skill) => ({
      id: skill.id, name: skill.name, description: skill.description, tags: skill.tags,
      estimated_tokens: skill.estimated_tokens, suggested: false, source: skill.extension ?? skill.source,
    }));

    // Merge cloud audit skills from env manifest if configured
    const cloudBundle = this.ensureCloudSkillBundle();
    const cloudSummaries = cloudBundle
      ? [...cloudBundle.values()].filter((s) => this.skillAllowed(s.id)).map((s) => ({
          id: s.id,
          name: s.name,
          description: s.description,
          tags: s.tags,
          estimated_tokens: s.estimated_tokens,
          suggested: false,
          source: "cloud" as const,
        }))
      : [];
    const mergedSummaries = tag
      ? summaries.filter((s) => s.tags.includes(tag)).concat(
          cloudSummaries.filter((s) => s.tags.includes(tag)),
        )
      : summaries.concat(cloudSummaries);
    mergedSummaries.push(...folderSummaries);

    // Compute suggested flags from recent tool output context
    const registry = loadSkillRegistry();
    const allSkills = [...registry.values(), ...(cloudBundle ? [...cloudBundle.values()] : [])];
    const suggestedIds = matchTriggers(
      this.ctx.recentToolResultTexts ?? [],
      allSkills,
    );

    const enriched = mergedSummaries.map((s) => ({
      ...s,
      suggested: suggestedIds.has(s.id),
    }));

    const total = enriched.length;
    const suggested_count = enriched.filter((s) => s.suggested).length;

    // Bus event: skill_listed — tracks JIT skill browse patterns for A/B
    // testing (#458).
    eventBus.emit("skill_listed", {
      total,
      suggested_count,
      tag,
      role: this.ctx.role,
    });

    return {
      success: true,
      output: {
        skills: enriched,
        total,
        suggested_count,
        diagnostics: discovered.diagnostics,
      },
    };
  }

  private loadSkill(args: Record<string, unknown>): ToolResult {
    const skillId = args.skill_id as string;
    if (!skillId) {
      // `list_skills` is merged into `load_skill`: no id lists what can be loaded.
      return this.listSkills(args);
    }
    if (!this.skillAllowed(skillId)) {
      return { success: false, output: null, error: `Skill "${skillId}" is not on this run's skill allow-list. Call load_skill with no skill_id to see permitted skills.` };
    }

    // Check for double-load
    if (this.ctx.loadedSkills?.has(skillId)) {
      return {
        success: true,
        output: { kind: "already_loaded", skill_id: skillId, message: "Skill already loaded" },
      };
    }

    let skill = getSkillById(skillId);
    let isFolderSkill = false;
    if (!skill) {
      const discovered = discoverAgentSkills({
        projectRoot: this.ctx.workspaceRoot ?? this.ctx.scopePath,
        ...(typeof this.ctx.skillDiscoveryOptions === "function" ? this.ctx.skillDiscoveryOptions() : this.ctx.skillDiscoveryOptions),
      });
      // A full ID loads that skill. A bare name loads the one skill that has it; several with the same name are an error, not a pick.
      let metadata = discovered.skills.find((candidate) => candidate.id === skillId);
      if (!metadata && !skillId.includes("/")) {
        const byName = resolveAgentSkillName(discovered.skills, skillId);
        if (byName && "ambiguous" in byName) {
          return { success: false, output: null, error: `Several skills are named "${skillId}". Call load_skill with one full ID: ${byName.ambiguous.join(", ")}.` };
        }
        if (byName) metadata = discovered.skills.find((candidate) => candidate.id === byName.id);
      }
      if (metadata) {
        skill = loadAgentSkill(metadata);
        isFolderSkill = true;
      }
    }

    // Fall through to cloud audit skills bundle if not found in built-in registry
    if (!skill) {
      const cloudBundle = this.ensureCloudSkillBundle();
      if (cloudBundle?.has(skillId)) {
        skill = cloudBundle.get(skillId)!;
      }
    }

    if (!skill) {
      return {
        success: false,
        output: null,
        error: `Unknown skill ID: "${skillId}". Call load_skill with no skill_id to see available skills.`,
      };
    }

    // Enforce role applicability
    if (!isFolderSkill && !skill.applicable_roles.includes(this.ctx.role as any)) {
      return {
        success: false,
        output: null,
        error: `Skill "${skillId}" is not applicable to the "${this.ctx.role}" role.`,
      };
    }

    // Track the loaded skill
    if (!this.ctx.loadedSkills) {
      this.ctx.loadedSkills = new Set();
    }
    this.ctx.loadedSkills.add(skillId);
    this.ctx.loadedSkills.add(skill.id);

    // Bus event: skill_loaded — tracks JIT skill usage for A/B testing (#458).
    eventBus.emit("skill_loaded", {
      skill_id: skill.id,
      name: skill.name,
      estimated_tokens: skill.estimated_tokens,
      role: this.ctx.role,
    });

    // Tool packs: only built-in skills (trusted source) may declare them. Packs
    // only advertise tools the run's role/scope/flag gates already allow; every
    // call still passes the dispatch gates.
    let packNote: { tools_available_next_turn: string[]; unavailable?: string[] } | undefined;
    const registry = !isFolderSkill ? (packToolsOf(this.ctx) ?? deferredToolsOf(this.ctx)) : undefined;
    if (registry && skill.tools?.length) {
      const wanted = resolvePacks(skill.tools).tools;
      const result = registry.load(wanted);
      packNote = { tools_available_next_turn: result.loaded, ...(result.unknown.length ? { unavailable: result.unknown } : {}) };
    }

    return {
      success: true,
      output: {
        kind: "skill_loaded",
        skill_id: skill.id,
        name: skill.name,
        estimated_tokens: skill.estimated_tokens,
        ...(packNote ?? {}),
        content: skill.content,
      },
    };
  }

  // Code index tools (0#659): validated and run in tools/code-index.ts against the granted folder.
  private async callersOfTool(args: Record<string, unknown>): Promise<ToolResult> { return runCodeIndexTool("callers_of", args, this.ctx.scopePath ?? this.ctx.workspaceRoot); }
  private async calleesOfTool(args: Record<string, unknown>): Promise<ToolResult> { return runCodeIndexTool("callees_of", args, this.ctx.scopePath ?? this.ctx.workspaceRoot); }
  private async routesTool(args: Record<string, unknown>): Promise<ToolResult> { return runCodeIndexTool("routes", args, this.ctx.scopePath ?? this.ctx.workspaceRoot); }
  private async traceToSinkTool(args: Record<string, unknown>): Promise<ToolResult> { return runCodeIndexTool("trace_to_sink", args, this.ctx.scopePath ?? this.ctx.workspaceRoot); }

  private async askOperator(args: Record<string, unknown>): Promise<ToolResult> {
    return askOperator(args, this.ctx, this._idFactory);
  }


  /**
   * Per-turn `check_messages` drain accounting. A child must not be able to
   * loop the receive tool within one turn to re-flood its own context, so
   * drains are capped per turn (see {@link MAX_DRAINS_PER_TURN}). `_msgDrainTurn`
   * records which turn `_msgDrainCount` applies to; when the executing turn
   * advances, the count resets. In-memory, session-scoped.
   */
  private _msgDrainTurn = -1;

  private _msgDrainCount = 0;


  /**
   * Every agent display name this executor has handed out, seeded with the
   * reserved primary name "Main". Used to uniquify each spawned agent's
   * task-derived name so no two agents in the fleet collide. Session-scoped.
   */
  private _assignedAgentNames: Set<string>;

  private readonly _workerFindings: Finding[];


  /**
   * Correlation id of the tool invocation currently being dispatched, set by
   * `execute()` from the caller-supplied id. `persistToolArtifact` stamps it
   * onto the `tool_artifact` row so an artifact (which carries the real URL /
   * method / command) joins EXACTLY to its `tool_calls` entry instead of being
   * matched by timestamp proximity. Null for callers that don't pass one.
   *
   * Async-local state also keeps nested/concurrent executable-agent calls
   * from borrowing another call's correlation id or cancellation signal.
   */
  private _backgroundAgentQueue?: BackgroundAgentQueue;


  /**
   * Optional bound factory for creating independent child (subagent) runtimes.
   * Received as the fourth constructor argument. Without this capability,
   * child construction fails closed rather than rediscovering credentials.
   */
  private _childRuntimeFactory: NativeRuntime["forkForSubagent"];

  private _workspaceIdentity?: WorkspaceIdentity;


  /**
   * Record a structured tool-failure / skip event (missing binary, buffer
   * limit, wrong lockfile, policy/scope denial). Fail-soft — never throws.
   * Exposed so the four reliability fixes classify their degraded paths.
   */
  private recordToolHealth(input: ToolHealthRecordInput): void {
    try {
      this._toolHealth.record(input);
    } catch {
      // Reporting is best-effort; never let it break a tool call.
    }
  }


  /** Subagent machinery lives in ./tools/subagent-{lifecycle,run,spawn}.ts and runs against this host view of the executor. */
  private _subagentImpl?: SubagentOps;
  private get subagentHost(): SubagentOps {
    const self = this;
    return this._subagentImpl ??= createSubagentHost({
      get ctx() { return self.ctx; },
      get db() { return self.db; },
      get _workerTree() { return self._workerTree; },
      get _workerFindings() { return self._workerFindings; },
      get _assignedAgentNames() { return self._assignedAgentNames; },
      get _childRuntimeFactory() { return self._childRuntimeFactory; },
      get _workspaceIdentity() { return self._workspaceIdentity; },
      set _workspaceIdentity(value) { self._workspaceIdentity = value; },
      get _backgroundAgentQueue() { return self._backgroundAgentQueue; },
      set _backgroundAgentQueue(value) { self._backgroundAgentQueue = value; },
      get _executionContext() { return self._executionContext; },
      recordToolHealth: (input) => self.recordToolHealth(input),
      usesTargetIdentity: (url) => self.usesTargetIdentity(url),
      subagentTools: (messaging, childId) => self.subagentTools(messaging, childId),
      emitWorkerLifecycle: (...a) => self.emitWorkerLifecycle(...a),
      buildSubagentLifecycleBase: (...a) => self.buildSubagentLifecycleBase(...a),
      loadSubagentDeps: (...a) => self.loadSubagentDeps(...a),
      acquireWorker: (...a) => self.acquireWorker(...a),
      admittedSubagentTools: (...a) => self.admittedSubagentTools(...a),
      admittedSubagentHttpMethods: (...a) => self.admittedSubagentHttpMethods(...a),
      admittedSubagentMaxTurns: (...a) => self.admittedSubagentMaxTurns(...a),
      subagentCompletionInstructions: (...a) => self.subagentCompletionInstructions(...a),
      delegatedFindingPersistence: (...a) => self.delegatedFindingPersistence(...a),
      delegatedFindingStatusUpdate: (...a) => self.delegatedFindingStatusUpdate(...a),
      mergeSubagentFindings: (...a) => self.mergeSubagentFindings(...a),
      runOneSubagent: (...a) => self.runOneSubagent(...a),
      runPersistentLoopOnce: (...a) => self.runPersistentLoopOnce(...a),
      spawnPersistentAgent: (...a) => self.spawnPersistentAgent(...a),
      spawnAgent: (...a) => self.spawnAgent(...a),
      spawnAgentBlocking: (...a) => self.spawnAgentBlocking(...a),
      spawnAgents: (...a) => self.spawnAgents(...a),
    }).impl;
  }

  private emitWorkerLifecycle(payload: SubagentLifecyclePayload): void { this.subagentHost.emitWorkerLifecycle(payload); }
  private buildSubagentLifecycleBase(...args: Parameters<SubagentOps["buildSubagentLifecycleBase"]>): SubagentLifecycleBase { return this.subagentHost.buildSubagentLifecycleBase(...args); }
  private loadSubagentDeps(): Promise<SubagentDeps> { return this.subagentHost.loadSubagentDeps(); }
  private acquireWorker(...args: Parameters<SubagentOps["acquireWorker"]>): ReturnType<AuditWorkerTree["acquire"]> { return this.subagentHost.acquireWorker(...args); }
  private admittedSubagentTools(requested: readonly string[] | undefined): string[] | undefined { return this.subagentHost.admittedSubagentTools(requested); }
  private admittedSubagentHttpMethods(requested: readonly WorkflowHttpMethod[] | undefined): WorkflowHttpMethod[] | undefined { return this.subagentHost.admittedSubagentHttpMethods(requested); }
  private admittedSubagentMaxTurns(requested: number | undefined): number | undefined { return this.subagentHost.admittedSubagentMaxTurns(requested); }
  private subagentCompletionInstructions(tools: readonly ToolDefinition[]): string { return this.subagentHost.subagentCompletionInstructions(tools); }
  private delegatedFindingPersistence(signal?: AbortSignal): ToolContext["persistDelegatedFinding"] { return this.subagentHost.delegatedFindingPersistence(signal); }
  private delegatedFindingStatusUpdate(signal?: AbortSignal): ToolContext["updateDelegatedFinding"] { return this.subagentHost.delegatedFindingStatusUpdate(signal); }
  private mergeSubagentFindings(findings: readonly Finding[], sink?: Finding[]): void { this.subagentHost.mergeSubagentFindings(findings, sink); }
  private runOneSubagent(...args: Parameters<SubagentOps["runOneSubagent"]>): ReturnType<SubagentOps["runOneSubagent"]> { return this.subagentHost.runOneSubagent(...args); }
  private runPersistentLoopOnce(...args: Parameters<SubagentOps["runPersistentLoopOnce"]>): ReturnType<SubagentOps["runPersistentLoopOnce"]> { return this.subagentHost.runPersistentLoopOnce(...args); }
  private spawnPersistentAgent(...args: Parameters<SubagentOps["spawnPersistentAgent"]>): Promise<ToolResult> { return this.subagentHost.spawnPersistentAgent(...args); }
  private spawnAgent(args: Record<string, unknown>): Promise<ToolResult> { return this.subagentHost.spawnAgent(args); }
  private spawnAgentBlocking(args: Record<string, unknown>): Promise<ToolResult> { return this.subagentHost.spawnAgentBlocking(args); }
  private spawnAgents(args: Record<string, unknown>): Promise<ToolResult> { return this.subagentHost.spawnAgents(args); }

  private subagentTools(messaging: MessagingRuntime | undefined, childId?: string): ToolDefinition[] {
    const inherited = this.ctx.delegationTools ?? getToolsForRole({ webSearchEnabled: this.ctx.webSearchEnabled });
    const packNames = packToolNames();
    return filterWorkflowAgentTools(inherited.filter(tool =>
      Object.hasOwn(TOOL_DEFINITIONS, tool.name) &&
      !packNames.has(tool.name) && // a child loads the pack itself through a skill; it never inherits it
      (this.ctx.webSearchEnabled !== false || tool.name !== "web_search") &&
      (tool.name !== "spawn_agent" || childId === undefined || this._workerTree.canDelegate(childId)),
    ).concat(REPORT_STATUS_TOOL, buildSendMessageTool(messaging), CHECK_MESSAGES_TOOL));
  }


  /**
   * Child-only status channel (Task 2). Strictly NON-PRIVILEGED: it records
   * nothing durable and touches no filesystem, network, or subprocess. The
   * sanitized line is echoed back so the child sees confirmation and keeps a
   * clean context; the actual `subagent_progress` emission happens in the
   * parent's `onTurn` hook (the only place that knows this child's `agent_id`),
   * so this handler must NOT emit. Reachable only by sub-agents — it is injected
   * into the sub-agent tool set and routed via CHILD_LOCAL_DISPATCH; it is not
   * in the global TOOL_DEFINITIONS / TOOL_DISPATCH tables, so normal scans and
   * the parent never see it.
   */
  private reportStatus(args: Record<string, unknown>): ToolResult {
    const note = sanitizeSubagentNote(args.status);
    if (!note) {
      return {
        success: false,
        output: null,
        error: "report_status requires a non-empty 'status' string",
      };
    }
    return { success: true, output: { recorded: true, status: note } };
  }


  /**
   * Child-only: send a short message to the parent, an enabled sibling, or the
   * operator.
   *
   * Grants NO authority. The addressing POLICY is the pure
   * {@link decideAddressing}; this handler only enforces the verdict, clamps the
   * body ({@link clampOutboundBody}), and hands inert prose to the mailbox. A
   * denial returns {@link AddressDecision}'s generic reason, which never names
   * another peer, so the roster cannot be probed. Reachable only by subagents
   * (injected into the sub-agent tool set, routed via CHILD_LOCAL_DISPATCH).
   */
  private sendPeerMessage(args: Record<string, unknown>): ToolResult {
    const rt = messagingRuntimeOf(this.ctx);
    if (!rt) {
      return { success: false, output: null, error: "Agent messaging is not available in this session." };
    }

    const to = args.to;
    if (typeof args.body !== "string" || args.body.trim().length === 0) {
      return { success: false, output: null, error: "send_message requires a non-empty 'body' string." };
    }

    const decision = decideAddressing(rt, to);
    if (!decision.allowed) {
      // The reason is deliberately generic — it never names a peer, so a child
      // cannot enumerate the roster by watching which addresses are refused.
      return { success: false, output: null, error: decision.reason };
    }

    const { body, truncated } = clampOutboundBody(args.body);
    // Date.now() is fine here (a tool handler, not pure logic); the mailbox and
    // the pure policy never read a clock.
    const ts = Date.now();
    const msg: HubMessage = {
      id: newMessageId(ts),
      from: rt.selfId,
      to: to as string,
      body,
      ts,
    };
    if (typeof args.reply_to === "string" && args.reply_to.length > 0) {
      msg.replyTo = args.reply_to;
    }

    const result = sendMessage(rt.projectPath, msg, rt.homeDir);
    if (!result.ok) {
      return { success: false, output: null, error: `Message could not be delivered (${result.reason ?? "io-error"}).` };
    }
    // Surface the send so an IRC-style chat view can render inter-agent traffic
    // live. Observability only — delivery already happened via the mailbox and
    // decideAddressing already authorized it; this event grants nothing.
    eventBus.emit("peer_message", {
      from: msg.from,
      to: msg.to,
      body: msg.body,
      ts: msg.ts,
      kind: msg.to === "all" ? "broadcast" : "peer",
      id: msg.id,
      ...(msg.replyTo ? { reply_to: msg.replyTo } : {}),
    });
    return {
      success: true,
      output: {
        delivered: true,
        to: to as string,
        truncated: truncated || result.truncated === true,
        dropped: result.dropped,
      },
    };
  }


  /**
   * Child-only: read and CONSUME messages addressed to this agent.
   *
   * Delivered bodies retain sender attribution and their original content.
   * The handler touches no authorization state. Drains are bounded per turn
   * and per drain so a chatty peer cannot flood this agent's context.
   */
  private checkPeerMessages(args: Record<string, unknown>): ToolResult {
    const rt = messagingRuntimeOf(this.ctx);
    if (!rt) {
      return { success: false, output: null, error: "Agent messaging is not available in this session." };
    }

    const offset = args.peer_offset ?? 0;
    if (!Number.isSafeInteger(offset) || (offset as number) < 0) {
      return { success: false, output: null, error: "peer_offset must be a non-negative safe integer" };
    }
    if (args.peers_only !== undefined && typeof args.peers_only !== "boolean") {
      return { success: false, output: null, error: "peers_only must be a boolean" };
    }
    const livePeers = rt.siblingChannelEnabled ? (rt.knownPeerIds ?? []) : [];
    const peers = livePeers.slice(offset as number, (offset as number) + SUBAGENT_PEER_PAGE_SIZE);
    const roster = {
      peers,
      peerCount: livePeers.length,
      ...((offset as number) + peers.length < livePeers.length
        ? { nextPeerOffset: (offset as number) + peers.length } : {}),
    };
    if (args.peers_only) return { success: true, output: roster };

    // Per-turn drain cap. Reset the counter when the executing turn advances.
    const turn = this.ctx.currentTurn ?? 0;
    if (turn !== this._msgDrainTurn) {
      this._msgDrainTurn = turn;
      this._msgDrainCount = 0;
    }
    if (this._msgDrainCount >= MAX_DRAINS_PER_TURN) {
      return {
        success: true,
        output: {
          messages: [],
          note: `check_messages is limited to ${MAX_DRAINS_PER_TURN} calls per turn; try again next turn.`,
        },
      };
    }
    this._msgDrainCount += 1;

    const inbound = drainInbox(rt.projectPath, rt.selfId, rt.homeDir);
    if (inbound.length === 0) {
      return { success: true, output: { messages: [], ...roster, note: "No new messages." } };
    }

    const { rendered, omitted } = renderInboundBatch(inbound);

    const messages = rendered.map((r) => r.text);
    return {
      success: true,
      output: {
        messages,
        ...roster,
        count: messages.length,
        ...(omitted > 0
          ? { note: `${omitted} older message(s) omitted this drain (per-drain cap).` }
          : {}),
      },
    };
  }
}

// ── Helper: get tools for a specific agent role ──

/** The one tool list every thread, child run and sentinel turn gets: all registered tools. */
export function getToolsForRole(opts?: { webSearchEnabled?: boolean }): ToolDefinition[] {
  const webSearch = opts?.webSearchEnabled ?? featureFlags.webSearch;
  const packTools = packToolNames();
  return filterWorkflowAgentTools(Object.keys(TOOL_DEFINITIONS)
    .filter((name) => webSearch || name !== "web_search")
    // Pack tools (code-index) are never in the default list; a loaded skill that declares the pack adds them.
    .filter((name) => !packTools.has(name))
    .map((name) => TOOL_DEFINITIONS[name]));
}

/** Definitions of every tool that only a skill pack can advertise. */
export function getPackToolDefinitions(): ToolDefinition[] {
  return [...packToolNames()].filter((name) => Object.hasOwn(TOOL_DEFINITIONS, name)).map((name) => TOOL_DEFINITIONS[name]!);
}
