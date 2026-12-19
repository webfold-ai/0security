import type { NativeContentBlock } from "../../runtime/types.js";
import type { ToolCall, ToolResult } from "../types.js";
import type { ToolExecutor } from "../tools.js";
import { features } from "../../config/features.js";
import type { LootLedger } from "../loot.js";
import type { ShadowJournal } from "../journal/shadow.js";
import type { maybeCreateTrustGraphSession } from "../trust-graph-runtime.js";
import { eventBus } from "../../events/bus.js";
import { toolCallPreview } from "../tool-preview.js";
import { newCorrelationId, buildToolCallLogEntry, type ToolCallLogEntry } from "../action-log.js";
import { shouldHarvestLoot, toolFailureText } from "./helpers.js";
import type { createFindingIngest } from "./finding-ingest.js";
import type { NativeAgentLoopOptions, NativeAgentState } from "./types.js";
import { redactText, redactValue } from "../../redaction/index.js";

type TurnTelemetry = Parameters<NonNullable<NativeAgentLoopOptions["onTurn"]>>[4];

/**
 * The loop values tool execution reads or appends to. The shared arrays, sets and
 * the state object are mutated in place, exactly as the closures in run.ts did.
 */
export interface TurnToolsHost {
  state: NativeAgentState;
  onToolUpdate: NativeAgentLoopOptions["onToolUpdate"];
  executor: ToolExecutor;
  executionSignal: AbortSignal;
  shadowJournal: ShadowJournal;
  loot: LootLedger | undefined;
  trustGraph: ReturnType<typeof maybeCreateTrustGraphSession>;
  publishSavedFinding: ReturnType<typeof createFindingIngest>["publishSavedFinding"];
}

export function createTurnTools(host: TurnToolsHost) {
  const {
    state, onToolUpdate, executor, executionSignal, shadowJournal, loot, trustGraph,
    publishSavedFinding,
  } = host;

  /** One turn's tool calls, run serially in model order; results are appended to the passed collections. */
  async function executeToolCalls(
    toolUseBlocks: Extract<NativeContentBlock, { type: "tool_use" }>[],
    toolCalls: ToolCall[],
    toolResults: ToolResult[],
    toolResultBlocks: NativeContentBlock[],
    actionLog: ToolCallLogEntry[],
    textContent: string,
    turnTelemetry: TurnTelemetry,
  ): Promise<void> {

    // Calls run one at a time, in model order, and driver authority is checked serially.
    for (const batch of toolUseBlocks.map((block) => [block])) {
      const pending = batch.map((block) => {
        const call: ToolCall = { name: block.name, arguments: block.input };
        toolCalls.push(call);
        onToolUpdate?.(state.turnCount, toolCalls, toolResults, textContent, turnTelemetry);
        // Correlation id for this single invocation — threaded into the executor
        // so any `tool_artifact` it persists carries the same key, and recorded
        // on the action-log entry below.
        const correlationId = newCorrelationId();
        const toolStartedAt = Date.now();

        // Bus event: tool_call_started. `args_preview` is a short, safe
        // rendering of the tool invocation suitable for dashboard UI.
        let argsPreview: string;
        try {
          argsPreview = toolCallPreview(call).slice(0, 200);
        } catch {
          argsPreview = block.name;
        }
        eventBus.emit("tool_call_started", {
          tool: block.name,
          turn: state.turnCount,
          args_preview: argsPreview,
          ts: toolStartedAt,
        });

        // Shadow journal: record the tool call (#494). `block.id` is the native
        // tool_use id; reuse it as the callId so the matching tool_result entry
        // joins to this call during rehydration.
        shadowJournal.append({
          kind: "tool_call",
          tool: block.name,
          arguments: block.input as Record<string, unknown>,
          turn: state.turnCount,
          callId: block.id,
        });

        const execution = executor.execute(call, { correlationId, signal: executionSignal })
          .then((toolResult) => ({ toolResult, toolEndedAt: Date.now() }));
        return { block, call, correlationId, toolStartedAt, execution };
      });
      // Drain every started call even if one throws, before crossing a stateful
      // barrier or propagating an executor failure. No orphaned rejections.
      const settled = await Promise.allSettled(pending.map((item) => item.execution));
      let batchFailure: { error: unknown } | undefined;
      for (const [index, item] of pending.entries()) {
        const { block, call, correlationId, toolStartedAt } = item;
        const outcome = settled[index];
        if (outcome.status === "rejected") {
          const error = outcome.reason;
          batchFailure ??= { error };
          continue;
        }
        const { toolResult, toolEndedAt } = outcome.value;
        // Normalize a failed result to a NON-EMPTY, informative reason at the
        // source (see the direct-driver path above): folds any captured exit
        // code / stdout tail into `error` so the model, the action log, the
        // shadow journal, the bus event, and the operator's TUI card all carry
        // the real failure detail instead of an empty/`unknown` placeholder.
        if (!toolResult.success) toolResult.error = toolFailureText(block.name, toolResult);

        // 0#567 — harvest reusable footholds from evidence-bearing tool
        // results into the loot ledger. This runs on the RAW output, before
        // redaction: the ledger is a local credential store, not an egress
        // seam, and a redacted value would be useless to it. Best-effort: a
        // harvest failure must never abort the agent loop.
        if (loot && toolResult.success && shouldHarvestLoot(block.name)) {
          try {
            const harvested = loot.harvest(JSON.stringify(toolResult.output), block.name, state.turnCount);
            // 0#771 — if any newly-harvested value matches a credential a
            // PRIOR scan recovered from a DIFFERENT source target, that's a
            // cross-target reuse → emit a `credential_shared` journal entry. No-op
            // when trustGraph is not opted in. Best-effort: never abort the loop.
            if (trustGraph && harvested.length > 0) {
              try {
                trustGraph.noteHarvest(harvested, state.turnCount);
              } catch {
                /* credential_shared emit is best-effort */
              }
            }
          } catch {
            /* harvesting is best-effort */
          }
        }

        // The output seam: every string below leaves this process (model
        // context, shadow journal, action log, event bus, finding ingest), so
        // it is redacted once here. A redaction failure propagates and aborts
        // the turn; there is no fallback to the raw value.
        const safeOutput = redactValue(toolResult.output);
        const safeError = toolResult.error === undefined ? undefined : redactText(toolResult.error);
        const safeResult: ToolResult = { ...toolResult, output: safeOutput, error: safeError };

        toolResults.push(safeResult);
        onToolUpdate?.(state.turnCount, toolCalls, toolResults, textContent, turnTelemetry);
        actionLog.push(
          buildToolCallLogEntry({
            call,
            correlationId,
            startedAt: toolStartedAt,
            endedAt: toolEndedAt,
            result: { success: toolResult.success, error: safeError },
          }),
        );

        // Shadow journal: record the tool result (#494). Large outputs are
        // sidecarred by the writer; here we only attach the redacted output and
        // let the writer's threshold logic decide. The writer redacts again as
        // the last line of defence. Errors are recorded too.
        shadowJournal.append({
          kind: "tool_result",
          tool: block.name,
          ok: toolResult.success,
          ...(toolResult.success ? { output: safeOutput } : { error: safeError }),
          turn: state.turnCount,
          callId: block.id,
        });

        // Bus event: tool_call_completed.
        eventBus.emit("tool_call_completed", {
          tool: block.name,
          turn: state.turnCount,
          duration_ms: toolEndedAt - toolStartedAt,
          status: toolResult.success ? "ok" : "error",
          // `safeError` is normalized non-empty on failure above; this `??` is
          // now purely defensive and stays honest, never "unknown".
          ...(toolResult.success ? {} : { error: safeError ?? `${block.name} failed without an error message` }),
          ts: toolEndedAt,
        });

        // Bus event: finding_ingested — fires whenever the agent successfully
        // saves a finding so downstream sinks (cloud relay, dashboard) see the
        // finding at creation time rather than waiting for the final report.
        await publishSavedFinding(call, safeResult);

        // The model sees the redacted form, never the raw tool output.
        const resultContent = toolResult.success
          ? JSON.stringify(safeOutput)
          : `Error: ${safeError}`;
        toolResultBlocks.push({
          type: "tool_result",
          tool_use_id: block.id,
          content: resultContent,
          is_error: !toolResult.success,
        });
      }
      if (batchFailure) throw batchFailure.error;
    }
  }

  return { executeToolCalls };
}
