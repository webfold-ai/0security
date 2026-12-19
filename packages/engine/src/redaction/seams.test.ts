import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createJournalWriter } from "../agent/journal/writer.js";
import { createTurnTools } from "../agent/native-loop/turn-tools.js";
import type { ToolExecutor } from "../agent/tools.js";
import { createOperationalEventSink } from "../events/operational-sink.js";
import type { Finding } from "../shared/index.js";
import { osecDB } from "../storage/database.js";
import { REDACTION_MARKER } from "./index.js";

/** Clearly synthetic values: a label plus a deterministic tail, never a real credential. */
const SYNTHETIC = {
  github: "ghp_SYNTHETICa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
  password: "SYNTHETIC-pa55w0rd-not-real",
  bearer: "SYNTHETIC-bearer-0123456789abcdef",
};
const ALL = Object.values(SYNTHETIC);

const PAYLOAD =
  `token=${SYNTHETIC.github}\n` +
  `Authorization: Bearer ${SYNTHETIC.bearer}\n` +
  `hook=https://deploy:${SYNTHETIC.password}@example.test/hook`;

function expectNoSynthetic(text: string): void {
  for (const value of ALL) expect(text).not.toContain(value);
  expect(text).toContain(REDACTION_MARKER);
}

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("the tool-result seam", () => {
  it("redacts before the model context, the shadow journal, the action log and the finding ingest", async () => {
    const journaled: unknown[] = [];
    const ingested: unknown[] = [];
    const host = {
      state: { turnCount: 1, findings: [] },
      onToolUpdate: undefined,
      executor: {
        execute: async () => ({ success: true, output: { stdout: PAYLOAD, exitCode: 0 } }),
      } as unknown as ToolExecutor,
      executionSignal: new AbortController().signal,
      shadowJournal: {
        enabled: true,
        append: (entry: unknown) => {
          journaled.push(entry);
        },
      },
      loot: undefined,
      trustGraph: undefined,
      publishSavedFinding: async (_call: unknown, result: unknown) => {
        ingested.push(result);
      },
    };
    const { executeToolCalls } = createTurnTools(host);

    const toolCalls: unknown[] = [];
    const toolResults: unknown[] = [];
    const blocks: Array<{ content?: string }> = [];
    const actionLog: unknown[] = [];
    await executeToolCalls(
      [{ type: "tool_use", id: "call-1", name: "bash", input: { command: "env" } }] as never,
      toolCalls as never,
      toolResults as never,
      blocks as never,
      actionLog as never,
      "",
      undefined as never,
    );

    expectNoSynthetic(blocks[0]!.content!);
    expectNoSynthetic(JSON.stringify(toolResults));
    expectNoSynthetic(JSON.stringify(journaled));
    expectNoSynthetic(JSON.stringify(ingested));
    expect((toolResults[0] as { output: { exitCode: number } }).output.exitCode).toBe(0);
  });
});

describe("the transcript and artifact seam", () => {
  it("redacts a journal entry and a sidecar artifact before they hit disk", () => {
    const root = mkdtempSync(join(tmpdir(), "0-redact-journal-"));
    roots.push(root);
    const writer = createJournalWriter({ runId: "run", rootDir: root });
    writer.append({
      kind: "dispatch",
      targetAgent: "scanner",
      objective: `read ${PAYLOAD}`,
      artifacts: [
        { name: "tool-output.txt", mediaType: "text/plain", content: PAYLOAD, forceSidecar: true },
      ],
    });

    const journal = readFileSync(writer.paths.journalPath, "utf8");
    expectNoSynthetic(journal);
    const artifactDir = writer.paths.artifactsDir;
    const files = readdirSync(artifactDir);
    expect(files.length).toBe(1);
    expectNoSynthetic(readFileSync(join(artifactDir, files[0]!), "utf8"));
  });

  it("keeps a binary artifact byte-for-byte", () => {
    const root = mkdtempSync(join(tmpdir(), "0-redact-journal-"));
    roots.push(root);
    const writer = createJournalWriter({ runId: "run", rootDir: root });
    const bytes = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x01]);
    writer.append({
      kind: "dispatch",
      targetAgent: "scanner",
      objective: "image",
      artifacts: [{ name: "shot.png", mediaType: "image/png", content: bytes, forceSidecar: true }],
    });
    const files = readdirSync(writer.paths.artifactsDir);
    expect(Buffer.from(readFileSync(join(writer.paths.artifactsDir, files[0]!)))).toEqual(Buffer.from(bytes));
  });
});

describe("the finding-persistence seam", () => {
  it("redacts finding text and evidence before the row is stored", () => {
    const db = new osecDB(":memory:");
    try {
      db.createScan({ target: "https://example.test", depth: "default", format: "json", runtime: "api" }, "scan");
      db.saveFinding("scan", {
        id: "finding-1",
        templateId: "test",
        title: `Leak ${SYNTHETIC.github}`,
        description: `found ${SYNTHETIC.bearer}`,
        severity: "medium",
        category: "sensitive-data-exposure",
        status: "verified",
        evidence: { request: `https://deploy:${SYNTHETIC.password}@example.test`, response: PAYLOAD },
        timestamp: Date.now(),
      } as unknown as Finding);
      const row = JSON.stringify(db.getFinding("finding-1"));
      expectNoSynthetic(row);
      expect(db.getFinding("finding-1")!.id).toBe("finding-1");
    } finally {
      db.close();
    }
  });
});

describe("the engine-log seam", () => {
  it("redacts an identifier before the operational NDJSON line reaches stderr", () => {
    const write = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      createOperationalEventSink().emit("tool_health", {
        tool: `https://deploy:${SYNTHETIC.password}@example.test`,
        category: "error",
        count: 1,
      });
      const line = write.mock.calls.map((call) => String(call[0])).join("");
      expectNoSynthetic(line);
    } finally {
      write.mockRestore();
    }
  });
});
