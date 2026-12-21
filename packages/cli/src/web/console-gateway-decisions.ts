import { ConsoleGatewayError, type DecisionResolution, type GatewayHost, type ManagedSession, type PendingDecision, type ResolvedDecision } from "./console-gateway-types.js";
import { parseDecisionResponse, validOperatorAnswer } from "./console-gateway-input.js";
import { approvalTimeoutMs, recordApprovalReceipt, type ConsoleSessionConfig, type ApprovalReceipt } from "@0/engine";
import type { DesktopConsoleDecision, DesktopConsoleDecisionResponse, DesktopConsoleSession } from "@0/engine/shared";

function receiptFor(host: GatewayHost, managed: ManagedSession, tool: string, risk: { level: string } | undefined, approved: boolean, resolution: DecisionResolution): ApprovalReceipt {
  return {
    version: 1,
    id: host.createId(),
    at: host.now().toISOString(),
    tool,
    ...(risk ? { risk: risk.level } : {}),
    decision: approved ? "approved" : "denied",
    reason: resolution,
    ...(process.env.ZERO_AGENT_PROFILE?.trim() ? { profile: process.env.ZERO_AGENT_PROFILE.trim() } : {}),
    ...(process.env.ZERO_AGENT_NAME?.trim() ? { agent: process.env.ZERO_AGENT_NAME.trim() } : {}),
  };
}

export function decisionCallbacks(host: GatewayHost, managed: ManagedSession): Pick<ConsoleSessionConfig, "approveTool" | "askOperator"> {
  return {
    approveTool: async (call, risk) => {
      // The selected profile's deadline wins over the environment default; a timeout is a deny.
      const timeoutMs = managed.approval ? managed.approval.timeoutSeconds * 1000 : approvalTimeoutMs();
      const response: ResolvedDecision = await host.requestDecision(managed, { kind: "tool", title: "Confirm tool action", detail: "Standard mode requires explicit confirmation before this action runs. Risk classification is advisory, never an authorization bypass.", call: host.withCallId(call), ...(risk ? { risk } : {}) }, managed.turnOwner ?? "session", managed.abort?.signal, undefined, call.name !== "mcp_tools_approve", timeoutMs);
      // Deny by default: only an explicit yes allows the action.
      const approved = response.approve === true;
      const recorded = recordApprovalReceipt(receiptFor(host, managed, call.name, risk, approved, response.resolution ?? "operator"));
      if (!recorded.ok) console.error(`[approval] receipt could not be recorded: ${recorded.error}`);
      return approved;
    },
    askOperator: async (request) => {
      const response = await host.requestDecision(managed, { kind: "operator-question", title: "Operator input requested", detail: "Answering provides information only; it authorizes no tool.", questions: request.questions.map((question) => ({ ...question, allowCustom: question.allowCustom || !question.options?.length, options: question.options?.map((option) => ({ label: option.label, ...(option.description ? { description: option.description } : {}), ...(option.recommended ? { recommended: true } : {}) })) })) }, managed.turnOwner ?? "session", managed.abort?.signal, (response) => !response.approve || validOperatorAnswer(request, response) !== null);
      return validOperatorAnswer(request, response);
    },
  };
}

export function requestDecision(host: GatewayHost, managed: ManagedSession, input: Omit<DesktopConsoleDecision, "id" | "context" | "ownerId">, ownerId: string, signal?: AbortSignal, validate?: PendingDecision["validate"], modeBasedToolApproval = false, timeoutMs?: number): Promise<ResolvedDecision> {
  if (managed.status === "closed" || signal?.aborted) return Promise.resolve({ approve: false, resolution: "aborted" });
  // A worker may have requested Standard approval just before the policy ack.
  if (modeBasedToolApproval && host.canApproveModeDecision(managed, ownerId, signal)) return Promise.resolve({ approve: true, resolution: "policy-auto" });
  const deferred = Promise.withResolvers<ResolvedDecision>();
  const decision: DesktopConsoleDecision = { ...input, id: host.createId(), ownerId, context: { role: managed.role, autonomyMode: "changes" } };
  let timer: ReturnType<typeof setTimeout> | undefined;
  const finish = (response: DesktopConsoleDecisionResponse, resolution: DecisionResolution): void => {
    if (timer) clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
    deferred.resolve({ ...response, resolution });
  };
  const settle = (response: DesktopConsoleDecisionResponse, resolution: DecisionResolution): void => {
    if (!managed.pending.delete(decision.id)) return;
    finish(response, resolution);
    host.emit(managed, { type: "decision-resolved", decisionId: decision.id, approved: response.approve === true });
    host.refreshStatus(managed);
  };
  const onAbort = (): void => settle({ approve: false }, "aborted");
  managed.pending.set(decision.id, { decision, modeBasedToolApproval, signal, ...(validate ? { validate } : {}), resolve: (response) => finish(response, "operator") });
  signal?.addEventListener("abort", onAbort, { once: true });
  if (timeoutMs !== undefined && timeoutMs > 0) {
    // A timeout is a deny. It also removes the request so a late answer cannot approve a stale action.
    timer = setTimeout(() => settle({ approve: false }, "timeout"), timeoutMs);
    timer.unref?.();
  }
  managed.status = "waiting"; host.emitSession(managed); host.emit(managed, { type: "decision", decision });
  return deferred.promise;
}

export function canApproveModeDecision(host: GatewayHost, managed: ManagedSession, ownerId: string | undefined, signal?: AbortSignal): boolean {
  return managed.autonomyConfirmedRevision === managed.autonomyRevision && managed.session?.approvals !== "ask" && managed.status !== "closed" && !managed.cancellation && !managed.forceStopBlocked && !managed.abort?.signal.aborted && !signal?.aborted && ownerId === (managed.turnOwner ?? "session") && !managed.pendingConfiguration;
}

export function approveModeDecisions(host: GatewayHost, managed: ManagedSession): void {
  for (const [id, pending] of managed.pending) {
    if (!pending.modeBasedToolApproval || !host.canApproveModeDecision(managed, pending.decision.ownerId, pending.signal)) continue;
    managed.pending.delete(id);
    pending.resolve({ approve: true });
    host.emit(managed, { type: "decision-resolved", decisionId: id, approved: true });
  }
  host.refreshStatus(managed);
}

export function denyDecisions(host: GatewayHost, managed: ManagedSession, ownerId?: string): void {
  for (const [id, pending] of managed.pending) if (ownerId === undefined || pending.decision.ownerId === ownerId) { managed.pending.delete(id); pending.resolve({ approve: false }); host.emit(managed, { type: "decision-resolved", decisionId: id, approved: false }); }
}

export function resolveDecision(host: GatewayHost, id: string, decisionId: string, raw: unknown): DesktopConsoleSession {
  const managed = host.requireOpen(id); const pending = managed.pending.get(decisionId);
  if (!pending) throw new ConsoleGatewayError("Approval request is no longer pending.", 404);
  const response = parseDecisionResponse(raw);
  if (response.approve && pending.validate && !pending.validate(response)) throw new ConsoleGatewayError("The answer does not satisfy the pending request.", 400);
  managed.pending.delete(decisionId); pending.resolve(response);
  host.emit(managed, { type: "decision-resolved", decisionId, approved: response.approve }); host.refreshStatus(managed);
  void host.processIdleWork(managed);
  return host.summary(managed);
}
