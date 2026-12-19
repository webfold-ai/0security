import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { redactedArgsPreview } from "../agent/action-log.js";
import { createJournalWriter } from "../agent/journal/writer.js";
import type { JournalArtifactInline } from "../agent/journal/types.js";
import { persistSession } from "../agent/native-loop/run-support.js";
import type { NativeAgentConfig, NativeAgentState } from "../agent/native-loop/types.js";
import { ToolExecutor } from "../agent/tools.js";
import type { ToolContext } from "../agent/types.js";
import { redactAuthValues } from "../agent/auth-redaction.js";
import type { osecDB } from "../storage/index.js";
import { redactContent } from "../telemetry/redaction.js";
import { REDACTION_MARKER } from "./index.js";

/** Clearly synthetic values: a label plus a deterministic tail, never a real credential. */
const SYNTHETIC = {
  github: "ghp_SYNTHETICa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
  // Assembled at runtime: a literal live-key-shaped string trips GitHub push
  // protection as if it were a real Stripe key. It is synthetic either way.
  stripe: ["sk", "live", "SYNTHETIC0123456789abcdef"].join("_"),
  gitlab: "glpat-SYNTHETIC0123456789abcdef",
  password: "SYNTHETIC-pa55w0rd-not-real",
};
const ALL = Object.values(SYNTHETIC);

function expectNoSynthetic(text: string): void {
  for (const value of ALL) expect(text).not.toContain(value);
  expect(text).toContain(REDACTION_MARKER);
}

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("G1: persisted bash tool artifacts", () => {
  it("redacts the artifact payload before logEvent writes it", () => {
    const captured: unknown[] = [];
    const db = { logEvent: (event: unknown) => captured.push(event) } as unknown as osecDB;
    const ctx = {
      scanId: "scan",
      target: "https://example.test",
      findings: [],
      attackResults: [],
      targetInfo: {},
    } as unknown as ToolContext;
    const executor = new ToolExecutor(ctx, db);
    const seam = executor as unknown as {
      persistToolArtifact(tool: string, data: Record<string, unknown>): void;
    };
    seam.persistToolArtifact("bash", {
      command: `curl -H "Authorization: Bearer ${SYNTHETIC.github}" https://deploy:${SYNTHETIC.password}@example.test`,
      output: `token=${SYNTHETIC.stripe}`,
    });
    expect(captured).toHaveLength(1);
    expectNoSynthetic(JSON.stringify(captured));
  });
});

describe("G2: action-log argument preview", () => {
  it("redacts a URL password and an sk_live_ value, not just header names", () => {
    const preview = redactedArgsPreview({
      url: `https://deploy:${SYNTHETIC.password}@example.test/hook`,
      key: SYNTHETIC.stripe,
    });
    expectNoSynthetic(preview);
  });
});

describe("G3: agent_sessions persistence", () => {
  it("redacts stored messages and the persisted tool context", () => {
    const saved: unknown[] = [];
    const db = { saveSession: (row: unknown) => saved.push(row) } as unknown as osecDB;
    const state = {
      sessionId: "session-1",
      turnCount: 2,
      messages: [{ role: "user", content: `tool output ${SYNTHETIC.github}` }],
      findings: [{ id: "finding-1", title: `Leak ${SYNTHETIC.stripe}`, evidence: { response: `https://deploy:${SYNTHETIC.password}@example.test` } }],
      attackResults: [],
      targetInfo: {},
    } as unknown as NativeAgentState;
    const config = { scanId: "scan", role: "attack" } as unknown as NativeAgentConfig;
    persistSession(db, state, config, "completed");
    expect(saved).toHaveLength(1);
    expectNoSynthetic(JSON.stringify(saved));
  });
});

describe("G4: analytics redaction", () => {
  it("runs the shared core, so sk_live_ and glpat are caught", () => {
    expectNoSynthetic(redactContent(`a ${SYNTHETIC.stripe} b ${SYNTHETIC.gitlab} c`));
  });
});

describe("auth literal seam", () => {
  it("runs the shared core even with no configured literals", () => {
    expectNoSynthetic(redactAuthValues(`x ${SYNTHETIC.stripe} y`, []));
  });
});

describe("inline binary artifacts", () => {
  it("stays byte-identical through the journal writer", () => {
    const root = mkdtempSync(join(tmpdir(), "0-redact-inline-"));
    roots.push(root);
    const writer = createJournalWriter({ runId: "run", rootDir: root });
    const bytes = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x01, 0x02]);
    writer.append({
      kind: "dispatch",
      targetAgent: "scanner",
      objective: "image",
      artifacts: [{ name: "inline.png", mediaType: "image/png", content: bytes }],
    });
    const entry = writer.load()[0]!;
    const artifact = entry.artifacts![0] as JournalArtifactInline;
    expect(artifact.kind).toBe("inline");
    expect(artifact.encoding).toBe("base64");
    expect(Buffer.from(artifact.content, "base64")).toEqual(Buffer.from(bytes));
  });
});

describe("round 2: long secrets at the stored seam", () => {
  it("stores a >2,000-char synthetic PEM key with 0 hits", () => {
    const root = mkdtempSync(join(tmpdir(), "0-redact-long-pem-"));
    roots.push(root);
    const writer = createJournalWriter({ runId: "run", rootDir: root });
    const line = `SYNTHETIC${"A".repeat(55)}`;
    const pem = `-----BEGIN RSA PRIVATE KEY-----\n${Array.from({ length: 35 }, () => line).join("\n")}\n-----END RSA PRIVATE KEY-----`;
    expect(pem.length).toBeGreaterThan(2000);
    writer.append({
      kind: "dispatch",
      targetAgent: "scanner",
      objective: "long pem",
      artifacts: [{ name: "key.pem", mediaType: "text/plain", content: pem, forceSidecar: true }],
    });
    const files = readdirSync(writer.paths.artifactsDir);
    expect(files).toHaveLength(1);
    const stored = readFileSync(join(writer.paths.artifactsDir, files[0]!), "utf8");
    expect(stored).not.toContain("SYNTHETIC");
    expect(stored).toContain(REDACTION_MARKER);
  });

  it("stores a >2,000-char synthetic sk_live_ value with 0 hits", () => {
    const root = mkdtempSync(join(tmpdir(), "0-redact-long-token-"));
    roots.push(root);
    const writer = createJournalWriter({ runId: "run", rootDir: root });
    const longStripe = `${["sk", "live"].join("_")}_SYNTHETIC${"A".repeat(2100)}`;
    expect(longStripe.length).toBeGreaterThan(2000);
    writer.append({ kind: "dispatch", targetAgent: "scanner", objective: `token ${longStripe}` });
    const stored = readFileSync(writer.paths.journalPath, "utf8");
    expect(stored).not.toContain(longStripe);
    expect(stored).not.toContain("SYNTHETICAAAA");
    expect(stored).toContain(REDACTION_MARKER);
  });
});
