import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ConsoleSession, ConsoleTurnOutcome, NativeMessage } from "@0/engine";
import { ConsoleGateway, type ConsoleGatewaySessionFactoryInput } from "./console-gateway.js";

const isolated = vi.hoisted(() => ({ captured: undefined as undefined | { config: Record<string, unknown> } }));

vi.mock("../host-console-session.js", () => ({
  // Pretend the Bun host worker is qualified so the gateway takes that path.
  hostConsoleSessionSupport: () => ({ supported: true }),
  createHostConsoleSession: (options: { config: Record<string, unknown> }) => {
    isolated.captured = options;
    return fixtureSession(options.config as unknown as ConsoleGatewaySessionFactoryInput);
  },
}));
vi.mock("../console-execution.js", () => ({ consoleExecutionProfile: () => "local" }));
vi.mock("./operator-services.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("./operator-services.js")>(),
  createWebConsoleRuntime: async () => ({ runtime: { resolvedModel: () => "fixture-model" }, info: { contextWindowTokens: 1000 } }),
}));

function outcome(text = "Finished."): ConsoleTurnOutcome {
  return { assistantText: text, toolCalls: [], usage: { inputTokens: 10, outputTokens: 5 }, budget: { tokensUsed: 15, tokenBudget: Infinity, iterations: 1, maxToolIterations: 100 }, stopReason: "end_turn" };
}

function fixtureSession(input: ConsoleGatewaySessionFactoryInput): ConsoleSession {
  const messages: NativeMessage[] = structuredClone(input.initialMessages ?? []);
  return {
    scanId: input.scanId, ready: Promise.resolve(), systemPrompt: "Fixture", tools: [], messages,
    approvals: input.approvals ?? "auto",
    configureWorkspace: () => undefined,
    setApprovals: () => undefined,
    setWebSearchEnabled: () => undefined,
    setWorkerPolicy: () => undefined,
    reconfigureRuntime: () => undefined,
    clearConversation: () => { messages.splice(0); },
    stopPersistentAgent: async () => true,
    stopPersistentAgents: async () => undefined,
    exportCheckpoint: () => { throw new Error("Fixture has no executable checkpoint"); },
    prepareHandoff: async () => ({}),
    cleanup: async () => undefined,
    async send(text: string) {
      messages.push({ role: "user", content: [{ type: "text", text }] });
      messages.push({ role: "assistant", content: [{ type: "text", text: "Complete final text." }] });
      return outcome("Complete final text.");
    },
  } as unknown as ConsoleSession;
}

const gateways: ConsoleGateway[] = [];
const homes: string[] = [];
const ENV_KEYS = ["ZERO_AGENT_PROFILES", "ZERO_AGENT_PROFILE", "ZERO_AGENT_POLICY_SET", "ZERO_AGENT_NAME", "ZERO_MCP"] as const;
const savedEnv = Object.fromEntries(ENV_KEYS.map(key => [key, process.env[key]]));

function gateway(): ConsoleGateway {
  const home = mkdtempSync(join(tmpdir(), "0-profile-gateway-")); homes.push(home);
  let id = 0;
  const instance = new ConsoleGateway({ homeDir: home, projectPath: "/fixture", createId: () => `profile-session-${++id}`, now: () => new Date("2026-12-21T00:00:00Z") });
  gateways.push(instance); return instance;
}

beforeEach(() => { isolated.captured = undefined; });
afterEach(async () => {
  await Promise.all(gateways.splice(0).map(instance => instance.closeAll()));
  for (const home of homes.splice(0)) rmSync(home, { recursive: true, force: true });
  for (const key of ENV_KEYS) { if (savedEnv[key] === undefined) delete process.env[key]; else process.env[key] = savedEnv[key]; }
});

describe("console agent profile on the host-console path", () => {
  it("threads the selected agent's approval row into the host worker config", async () => {
    const dir = mkdtempSync(join(tmpdir(), "0-profile-file-")); homes.push(dir);
    const file = join(dir, "agent-profiles.v1.json");
    writeFileSync(file, JSON.stringify({ apiVersion: 1, kind: "AgentProfiles", profiles: { console: { version: 1, description: "fixture", agents: {
      console: { approval: { policy: "deny", timeoutSeconds: 42 } },
    } } } }));
    process.env.ZERO_AGENT_PROFILES = file;
    process.env.ZERO_AGENT_PROFILE = "console";
    // The fixture row is not the Telos set's render; the load-time check is turned off for it, loudly.
    process.env.ZERO_AGENT_POLICY_SET = "none";
    process.env.ZERO_AGENT_NAME = "console";
    process.env.ZERO_MCP = "[]";
    const instance = gateway();
    const chat = instance.create({});
    await instance.send(chat.id, "hello");
    await vi.waitFor(() => expect(isolated.captured).toBeDefined());
    expect(isolated.captured!.config.approvalPolicy).toEqual({ policy: "deny", timeoutSeconds: 42 });
  });
});
