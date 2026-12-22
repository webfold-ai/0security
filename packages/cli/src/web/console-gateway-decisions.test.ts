import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, test, vi } from "vitest";
import { decisionCallbacks, requestDecision } from "./console-gateway-decisions.js";
import type { GatewayHost, ManagedSession, ResolvedDecision } from "./console-gateway-types.js";

const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); delete process.env.ZERO_APPROVAL_RECEIPT_PATH; });

function fakeHost(request: (input: unknown) => Promise<ResolvedDecision> = async () => ({ approve: false })) {
  const emitted: unknown[] = [];
  const host = {
    now: () => new Date("2026-12-21T00:00:00.000Z"),
    createId: () => `id-${emitted.length}`,
    emit: (_managed: ManagedSession, event: unknown) => { emitted.push(event); },
    emitSession: () => undefined,
    refreshStatus: () => undefined,
    canApproveModeDecision: () => false,
    withCallId: (call: unknown) => call,
    requestDecision: vi.fn(request),
  };
  return { host: host as unknown as GatewayHost, emitted, request };
}

function managed(): ManagedSession {
  return { status: "ready", pending: new Map(), role: "audit", turnOwner: "session" } as unknown as ManagedSession;
}

describe("requestDecision", () => {
  test("an operator answer resolves as an operator decision", async () => {
    const { host } = fakeHost();
    const session = managed();
    const pending = requestDecision(host, session, { kind: "tool", title: "t", detail: "d" }, "session");
    const id = [...session.pending.keys()][0]!;
    session.pending.get(id)!.resolve({ approve: true });
    await expect(pending).resolves.toMatchObject({ approve: true, resolution: "operator" });
  });

  test("a timeout is a deny and removes the pending request", async () => {
    const { host, emitted } = fakeHost();
    const session = managed();
    const result = await requestDecision(host, session, { kind: "tool", title: "t", detail: "d" }, "session", undefined, undefined, false, 10);
    expect(result).toMatchObject({ approve: false, resolution: "timeout" });
    expect(session.pending.size).toBe(0);
    expect(emitted).toContainEqual({ type: "decision-resolved", decisionId: expect.any(String), approved: false });
  });

  test("an aborted turn is a deny", async () => {
    const { host } = fakeHost();
    const session = managed();
    const abort = new AbortController();
    const pending = requestDecision(host, session, { kind: "tool", title: "t", detail: "d" }, "session", abort.signal);
    abort.abort();
    await expect(pending).resolves.toMatchObject({ approve: false, resolution: "aborted" });
    expect(session.pending.size).toBe(0);
  });
});

describe("approveTool receipts", () => {
  test("an approval succeeds and records an approved receipt; a denial records a denial", async () => {
    const dir = mkdtempSync(join(tmpdir(), "0-decisions-")); dirs.push(dir);
    const path = join(dir, "receipts.jsonl");
    process.env.ZERO_APPROVAL_RECEIPT_PATH = path;
    const answers: ResolvedDecision[] = [{ approve: true, resolution: "operator" }, { approve: false, resolution: "timeout" }];
    const { host } = fakeHost(async () => answers.shift()!);
    const callbacks = decisionCallbacks(host, managed());
    await expect(callbacks.approveTool!({ name: "mcp__netbird__delete_peer", arguments: {} })).resolves.toBe(true);
    await expect(callbacks.approveTool!({ name: "mcp__netbird__delete_peer", arguments: {} })).resolves.toBe(false);
    const lines = readFileSync(path, "utf8").trim().split("\n").map(line => JSON.parse(line));
    expect(lines.map(line => [line.tool, line.decision, line.reason])).toEqual([
      ["mcp__netbird__delete_peer", "approved", "operator"],
      ["mcp__netbird__delete_peer", "denied", "timeout"],
    ]);
    expect(readFileSync(path, "utf8")).not.toContain("delete_peer\",\"arguments");
  });

  test("the profile's approval deadline bounds the wait and a timeout denies", async () => {
    const dir = mkdtempSync(join(tmpdir(), "0-decisions-")); dirs.push(dir);
    const path = join(dir, "receipts.jsonl");
    process.env.ZERO_APPROVAL_RECEIPT_PATH = path;
    const { host } = fakeHost();
    (host as unknown as { requestDecision: GatewayHost["requestDecision"] }).requestDecision = (managedSession, input, ownerId, signal, validate, modeBased, timeoutMs) => requestDecision(host, managedSession, input, ownerId, signal, validate, modeBased, timeoutMs);
    const session = managed();
    session.approval = { policy: "ask", timeoutSeconds: 1 };
    vi.useFakeTimers();
    try {
      const pending = decisionCallbacks(host, session).approveTool!({ name: "bash", arguments: { command: "echo hi" } });
      await vi.advanceTimersByTimeAsync(999);
      expect(session.pending.size).toBe(1); // the profile deadline, not the 300s environment default
      await vi.advanceTimersByTimeAsync(1);
      await expect(pending).resolves.toBe(false);
      expect(session.pending.size).toBe(0);
      expect(JSON.parse(readFileSync(path, "utf8").trim()).reason).toBe("timeout");
    } finally { vi.useRealTimers(); }
  });
});
