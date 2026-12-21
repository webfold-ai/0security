import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, test } from "vitest";
import { approvalReceiptPath, approvalTimeoutMs, recordApprovalReceipt, type ApprovalReceipt } from "./approval-receipt.js";

const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "0-approval-receipt-"));
  dirs.push(dir);
  return dir;
}

const receipt: ApprovalReceipt = { version: 1, id: "r1", at: "2026-12-21T00:00:00.000Z", tool: "mcp__netbird__delete_peer", risk: "destructive", decision: "denied", reason: "timeout", profile: "console", agent: "console" };

describe("approval receipts", () => {
  test("appends one JSON line per decision, 0600 in a private directory", () => {
    const path = join(scratch(), "state", "approval-receipts.jsonl");
    expect(recordApprovalReceipt(receipt, path)).toEqual({ ok: true });
    expect(recordApprovalReceipt({ ...receipt, id: "r2", decision: "approved", reason: "operator" }, path)).toEqual({ ok: true });
    const lines = readFileSync(path, "utf8").trim().split("\n").map(line => JSON.parse(line));
    expect(lines.map(line => [line.id, line.decision, line.reason])).toEqual([["r1", "denied", "timeout"], ["r2", "approved", "operator"]]);
    expect(statSync(path).mode & 0o777).toBe(0o600);
  });

  test("a receipt carries no arguments or output", () => {
    const path = join(scratch(), "r.jsonl");
    recordApprovalReceipt({ ...receipt, tool: "mcp__operately__get_task" }, path);
    const text = readFileSync(path, "utf8");
    expect(text).not.toMatch(/Bearer|token|arguments|output/i);
  });

  test("an unwritable path returns an error instead of throwing", () => {
    const path = join(scratch(), "file");
    recordApprovalReceipt(receipt, path);
    chmodSync(path, 0o400);
    const result = recordApprovalReceipt(receipt, join(path, "child.jsonl"));
    expect(result.ok).toBe(false);
  });
});

describe("approval path and timeout", () => {
  test("an explicit path wins over the state directory", () => {
    expect(approvalReceiptPath({ ZERO_APPROVAL_RECEIPT_PATH: "/data/receipts.jsonl" })).toBe("/data/receipts.jsonl");
    expect(approvalReceiptPath({ HOME: "/home/agent" })).toBe("/home/agent/.0/approval-receipts.jsonl");
  });
  test("a bad or missing timeout falls back; a timeout is always positive", () => {
    expect(approvalTimeoutMs({ ZERO_APPROVAL_TIMEOUT_SECONDS: "60" })).toBe(60_000);
    expect(approvalTimeoutMs({})).toBe(300_000);
    expect(approvalTimeoutMs({ ZERO_APPROVAL_TIMEOUT_SECONDS: "0" })).toBe(1_000);
    expect(approvalTimeoutMs({ ZERO_APPROVAL_TIMEOUT_SECONDS: "nope" })).toBe(300_000);
  });
});
