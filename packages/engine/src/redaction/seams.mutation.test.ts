/**
 * Mutation control for the output-redaction seams.
 *
 * The shared core is replaced by the identity here. Each case asserts that the
 * synthetic value SURVIVES - i.e. that the matching assertion in seams.test.ts
 * would be red without the seam. A passing test in this file means the seam is
 * what removes the value, not something else on the path.
 */
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("./index.js", () => ({
  REDACTION_MARKER: "[REDACTED]",
  RedactionUnavailableError: class extends Error {},
  redactText: (text: string) => text,
  redactTextBounded: (text: string) => text,
  redactValue: <T>(value: T) => value,
  REDACTION_WINDOW: 2048,
  REDACTION_OVERLAP: 1024,
  redactOrWithhold: (text: string) => text,
}));

const { createJournalWriter } = await import("../agent/journal/writer.js");
const { createTurnTools } = await import("../agent/native-loop/turn-tools.js");
const { osecDB } = await import("../storage/database.js");
const { createOperationalEventSink } = await import("../events/operational-sink.js");
const { redactAuthValues } = await import("../agent/auth-redaction.js");
import type { ToolExecutor } from "../agent/tools.js";
import type { Finding } from "../shared/index.js";

const SYNTHETIC = "ghp_SYNTHETICa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6";
const SYNTHETIC_PASSWORD = "SYNTHETIC-pa55w0rd-not-real";
const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("mutation control: no seam", () => {
  it("leaves the tool result, shadow journal and finding ingest raw", async () => {
    const journaled: unknown[] = [];
    const ingested: unknown[] = [];
    const host = {
      state: { turnCount: 1, findings: [] },
      onToolUpdate: undefined,
      executor: {
        execute: async () => ({ success: true, output: { stdout: SYNTHETIC } }),
      } as unknown as ToolExecutor,
      executionSignal: new AbortController().signal,
      shadowJournal: { enabled: true, append: (entry: unknown) => journaled.push(entry) },
      loot: undefined,
      trustGraph: undefined,
      publishSavedFinding: async (_call: unknown, result: unknown) => ingested.push(result),
    };
    const { executeToolCalls } = createTurnTools(host);
    const blocks: Array<{ content?: string }> = [];
    await executeToolCalls(
      [{ type: "tool_use", id: "call-1", name: "bash", input: { command: "env" } }] as never,
      [] as never,
      [] as never,
      blocks as never,
      [] as never,
      "",
      undefined as never,
    );
    expect(blocks[0]!.content).toContain(SYNTHETIC);
    expect(JSON.stringify(journaled)).toContain(SYNTHETIC);
    expect(JSON.stringify(ingested)).toContain(SYNTHETIC);
  });

  it("leaves the journal entry and its artifact raw", () => {
    const root = mkdtempSync(join(tmpdir(), "0-redact-mutation-"));
    roots.push(root);
    const writer = createJournalWriter({ runId: "run", rootDir: root });
    writer.append({
      kind: "dispatch",
      targetAgent: "scanner",
      objective: SYNTHETIC,
      artifacts: [{ name: "out.txt", mediaType: "text/plain", content: SYNTHETIC, forceSidecar: true }],
    });
    expect(readFileSync(writer.paths.journalPath, "utf8")).toContain(SYNTHETIC);
    const files = readdirSync(writer.paths.artifactsDir);
    expect(readFileSync(join(writer.paths.artifactsDir, files[0]!), "utf8")).toContain(SYNTHETIC);
  });

  it("leaves the persisted finding raw", () => {
    const db = new osecDB(":memory:");
    try {
      db.createScan({ target: "https://example.test", depth: "default", format: "json", runtime: "api" }, "scan");
      db.saveFinding("scan", {
        id: "finding-1",
        templateId: "test",
        title: SYNTHETIC,
        description: "d",
        severity: "medium",
        category: "sensitive-data-exposure",
        status: "verified",
        evidence: { request: "r", response: SYNTHETIC },
        timestamp: Date.now(),
      } as unknown as Finding);
      expect(JSON.stringify(db.getFinding("finding-1"))).toContain(SYNTHETIC);
    } finally {
      db.close();
    }
  });

  it("leaves the operational log and the auth seam raw", () => {
    const write = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      createOperationalEventSink().emit("tool_health", {
        tool: `https://deploy:${SYNTHETIC_PASSWORD}@example.test`,
        category: "error",
      });
      const line = write.mock.calls.map((call) => String(call[0])).join("");
      expect(line).toContain(SYNTHETIC_PASSWORD);
    } finally {
      write.mockRestore();
    }
    expect(redactAuthValues(`x ${SYNTHETIC} y`, [])).toContain(SYNTHETIC);
  });
});
