/**
 * Approval receipts: a durable, secret-free record of every consent decision.
 *
 * When an agent action needs consent (a write or an egress through an MCP tool,
 * a scan that sends data out), the operator approves or denies it in one
 * action. The decision is appended as one JSON line and enforced:
 *
 *   - deny by default: only an explicit `approve: true` allows the action;
 *   - a timeout is a deny, never an allow;
 *   - an aborted turn is a deny.
 *
 * A receipt carries the tool name, the advisory risk level and the decision -
 * never the call arguments or output, so no secret can reach the file.
 */

import { chmodSync, closeSync, mkdirSync, openSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";
import { homeStateDir } from "../shared/paths.js";

/** Why a decision ended the way it did. */
export type ApprovalResolution = "operator" | "timeout" | "aborted" | "no-channel" | "policy-auto";

export interface ApprovalReceipt {
  readonly version: 1;
  readonly id: string;
  readonly at: string;
  readonly tool: string;
  readonly risk?: string;
  readonly decision: "approved" | "denied";
  readonly reason: ApprovalResolution;
  readonly profile?: string;
  readonly agent?: string;
}

/** Where receipts go: an explicit path, else the private state directory. */
export function approvalReceiptPath(env: NodeJS.ProcessEnv = process.env): string {
  const explicit = env.ZERO_APPROVAL_RECEIPT_PATH?.trim();
  return explicit ? explicit : join(homeStateDir(env.HOME), "approval-receipts.jsonl");
}

/** Seconds to wait for an operator before the decision is denied. */
export function approvalTimeoutMs(env: NodeJS.ProcessEnv = process.env, fallbackSeconds = 300): number {
  const raw = env.ZERO_APPROVAL_TIMEOUT_SECONDS?.trim();
  const seconds = raw && /^[0-9]+$/.test(raw) ? Number(raw) : fallbackSeconds;
  return Math.max(1, seconds) * 1000;
}

/**
 * Append one receipt. The file is created 0600 inside a 0700 directory and each
 * line is written with one append (O_APPEND), so concurrent agents cannot
 * interleave half-lines. Returns an error instead of throwing: a receipt
 * failure must be reported, and the decision itself stays denied by default.
 */
export function recordApprovalReceipt(receipt: ApprovalReceipt, path: string = approvalReceiptPath()): { ok: true } | { ok: false; error: string } {
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const fd = openSync(path, "a", 0o600);
    try {
      chmodSync(path, 0o600);
      writeSync(fd, `${JSON.stringify(receipt)}\n`);
    } finally {
      closeSync(fd);
    }
    return { ok: true };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}
