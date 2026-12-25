import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, test, vi } from "vitest";
import { createConsoleSession, type NativeRuntime, type NativeRuntimeResult } from "@0/engine";
import { fileURLToPath } from "node:url";
import { POLICY_SET_BESIDE, POLICY_SET_OFF, consoleAgentScope, consoleMcpConfig, connectConsoleMcp } from "./console-mcp.js";
const homes: string[] = [];
afterEach(() => { for (const home of homes.splice(0)) rmSync(home, { recursive: true, force: true }); });
function fixture() {
  const home = mkdtempSync(join(tmpdir(), "0-mcp-config-")); homes.push(home);
  const root = join(home, "0verse"); mkdirSync(join(root, "src/zeroverse"), { recursive: true }); mkdirSync(join(root, ".venv/bin"), { recursive: true });
  writeFileSync(join(root, "src/zeroverse/mcp.py"), ""); writeFileSync(join(root, ".venv/bin/python"), ""); return { home, root };
}
test("explicit MCP config takes precedence over local auto discovery", () => {
  const { home } = fixture(); expect(consoleMcpConfig(home, { ZERO_MCP: "[]" })).toEqual([]);
  expect(consoleMcpConfig(home, { ZERO_0VERSE_MCP: "0" })).toEqual([]);
});
test("discovers local MCP tools with workspace cwd and source interpreter", () => {
  const { home, root } = fixture(); const config = consoleMcpConfig(home, { PYTHONPATH: "/existing", ZERO_0VERSE_RUNTIME_CONFIG: join(home, "absent-runtime"), OPENAI_API_KEY: "must-not-inherit" });
  expect(config).toMatchObject([{ id: "zeroverse", command: join(root, ".venv/bin/python"), args: ["-m", "zeroverse.mcp"], cwd: home, env: { PYTHONUNBUFFERED: "1", PYTHONPATH: `${root}/src:/existing` } }]);
  expect("env" in config[0]! && config[0].env?.OPENAI_API_KEY).toBeUndefined();
  expect("env" in config[0]! && config[0].env?.ZEROVERSE_FLYWHEEL).toBe("1");
});
test("explicit broken source/environment is reported instead of silently losing tools", () => {
  const { home, root } = fixture(); rmSync(join(root, ".venv/bin/python"));
  expect(() => consoleMcpConfig(home, { ZERO_0VERSE_RUNTIME_CONFIG: join(home, "absent-runtime") })).toThrow(/local environment/);
  expect(() => consoleMcpConfig(home, { ZERO_0VERSE_ROOT: join(home, "missing") })).toThrow(/source not found/);
});

test("a missing 0verse environment is skipped with one log line instead of failing the console", async () => {
  const { home, root } = fixture(); rmSync(join(root, ".venv/bin/python"));
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  try {
    const env = { ZERO_0VERSE_RUNTIME_CONFIG: join(home, "absent-runtime"), ZERO_0VERSE_ROOT: root };
    await expect(connectConsoleMcp(home, env)).resolves.toBeUndefined();
    await connectConsoleMcp(home, env);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]![0])).toContain("0verse MCP skipped");
  } finally { warn.mockRestore(); }
});

test.runIf(process.env.ZERO_TEST_LOCAL_0VERSE === "1")("real local MCP handshake discovers tools without a model request", async () => {
  const env = { ...process.env }; delete env.ZERO_MCP;
  const host = await connectConsoleMcp(process.cwd(), env);
  try {
    expect(host?.serverIds()).toContain("zeroverse");
    const tools = host!.registeredTools().map(tool => tool.name);
    expect(tools).toContain("mcp__zeroverse__scan_binary");
    expect(tools).toContain("mcp__zeroverse__get_report");
    expect(tools).toContain("mcp__zeroverse__triage_binary");
    expect(tools).toContain("mcp__zeroverse__preflight_binary");
    expect(tools).toContain("mcp__zeroverse__get_capabilities");
    expect(tools).toContain("mcp__zeroverse__list_bug_classes");
    expect(tools).toContain("mcp__zeroverse__recall_similar");
    const capabilities = await host!.callTool("mcp__zeroverse__get_capabilities", {});
    expect(capabilities.success).toBe(true);
    expect(JSON.stringify(capabilities.output)).toContain("scan_binary");
    expect(host!.toolGateFlags("mcp__zeroverse__scan_binary")).toEqual({ networkCapable: true, localScope: true, readOnly: false });
    const replies: NativeRuntimeResult[] = [
      { content: [
        { type: "tool_use", id: "discover", name: "mcp__zeroverse__get_capabilities", input: {} },
        { type: "tool_use", id: "classes", name: "mcp__zeroverse__list_bug_classes", input: {} },
        { type: "tool_use", id: "unknown", name: "mcp__zeroverse__unregistered", input: {} },
      ], stopReason: "tool_use", durationMs: 1 },
      { content: [{ type: "text", text: "Finished" }], stopReason: "end_turn", durationMs: 1 },
    ];
    const runtime: NativeRuntime = { type: "api", isAvailable: async () => true, executeNative: async () => replies.shift()! };
    const session = createConsoleSession({ runtime, mcpHost: host, autonomyMode: "standard", workspaceRoot: process.cwd() });
    try {
      expect(session.tools.filter(tool => tool.name.startsWith("mcp__zeroverse__"))).toHaveLength(9);
      const result = await session.send("Discover the local binary analysis tools");
      expect(result.toolCalls).toHaveLength(3);
      expect(result.toolCalls[0].result.success).toBe(true);
      expect(result.toolCalls[1].result.success).toBe(true);
      expect(result.toolCalls[2].result.success).toBe(false);
      expect(result.toolCalls[2].result.error).toContain("unresolved capability");
    } finally { await session.cleanup(); }
  } finally { await host?.closeAll(); }
}, 20_000);

test("runtime setup paths are injected while explicit runtime env wins", () => {
  const { home, root } = fixture(); const runtime = join(home, "runtime.json");
  writeFileSync(runtime, JSON.stringify({ version: 1, pythonPath: join(root, ".venv/bin/python"), ghidraInstallDir: home, javaHome: root }));
  const config = consoleMcpConfig(home, { ZERO_0VERSE_RUNTIME_CONFIG: runtime, JAVA_HOME: home, ZEROVERSE_FLYWHEEL: "0" })[0]!;
  expect("env" in config && config.env).toMatchObject({ GHIDRA_INSTALL_DIR: home, JAVA_HOME: home, ZEROVERSE_WORKSPACE_ROOT: home, ZEROVERSE_FLYWHEEL: "0" });
});

describeProfiles();
function describeProfiles() {
  test("a profile scopes the MCP servers an agent gets, and an unknown agent gets none", () => {
    const { home } = fixture();
    const file = join(home, "profiles.json");
    writeFileSync(file, JSON.stringify({
      apiVersion: 1, kind: "AgentProfiles",
      profiles: { console: { version: 1, description: "test", agents: {
        console: { mcp: { grants: [{ server: "operately" }] } },
        code: { mcp: { grants: [{ server: "operately", tools: ["get_task"] }] } },
      } } },
    }));
    const env = {
      ZERO_MCP: JSON.stringify([{ id: "operately", url: "https://projects.example/mcp" }, { id: "netbird", url: "https://netbird.example/mcp" }]),
      ZERO_AGENT_PROFILES: file, ZERO_AGENT_PROFILE: "console",
      // This fixture is not the Telos set's render: the check is turned off, loudly (see the policy-set tests below).
      ZERO_AGENT_POLICY_SET: POLICY_SET_OFF,
    };
    expect(consoleAgentScope(home, { ...env, ZERO_AGENT_NAME: "code" }).configs.map(config => config.id)).toEqual(["operately"]);
    expect(consoleAgentScope(home, { ...env, ZERO_AGENT_NAME: "unknown" }).configs).toEqual([]);
    expect(consoleAgentScope(home, env).configs.map(config => config.id)).toEqual(["operately"]);
    expect(() => consoleAgentScope(home, { ...env, ZERO_AGENT_PROFILE: "nope" })).toThrow(/Unknown agent profile/);
    expect(() => consoleAgentScope(home, { ...env, ZERO_AGENT_PROFILE: undefined })).toThrow(/names no profile/);
  });

  test("a profile naming a server this deployment does not have is refused", () => {
    const { home } = fixture();
    const file = join(home, "profiles.json");
    writeFileSync(file, JSON.stringify({ apiVersion: 1, kind: "AgentProfiles", profiles: { console: { version: 1, description: "test", agents: { console: { mcp: { grants: [{ server: "ghost" }] } } } } } }));
    expect(() => consoleAgentScope(home, { ZERO_MCP: "[]", ZERO_AGENT_PROFILES: file, ZERO_AGENT_PROFILE: "console", ZERO_AGENT_POLICY_SET: POLICY_SET_OFF })).toThrow(/unknown MCP server "ghost"/);
  });

  test("the committed profile file and the pinned Telos set load together: every granted server survives for its agent", () => {
    const { home } = fixture();
    const root = fileURLToPath(new URL("../../../", import.meta.url));
    const env = {
      ZERO_MCP: JSON.stringify(["nexus", "operately", "telos-bridge", "pangolin", "netbird"].map(id => ({ id, url: `https://${id}.example/mcp` }))),
      ZERO_AGENT_PROFILES: join(root, "config/agent-profiles.v1.json"), ZERO_AGENT_PROFILE: "console",
    };
    const servers = (agent: string): string[] => consoleAgentScope(home, { ...env, ZERO_AGENT_NAME: agent }).configs.map(config => config.id);
    expect(servers("console")).toEqual(["nexus", "operately", "telos-bridge", "pangolin", "netbird"]);
    expect(servers("code")).toEqual(["nexus", "operately"]);
    expect(servers("security")).toEqual(["telos-bridge", "pangolin", "netbird"]);
    expect(servers("discovery")).toEqual(["pangolin", "netbird"]);
    expect(servers("verify")).toEqual(["operately", "telos-bridge"]);
    expect(servers("report")).toEqual(["operately", "telos-bridge"]);
    const scope = consoleAgentScope(home, env);
    expect(scope.policySet).toBe(join(root, "config", POLICY_SET_BESIDE));
    expect(scope.grants?.map(grant => [grant.server, grant.tools?.length])).toEqual([["nexus", 3], ["operately", 49], ["telos-bridge", 5], ["pangolin", 6], ["netbird", 31]]);
    expect(consoleAgentScope(home, { ...env, ZERO_AGENT_NAME: "ghost" })).toMatchObject({ configs: [], grants: [], policySet: scope.policySet });
  });

  test("a profile file that differs from the Telos set is refused at load, naming the difference; a missing set is a named error, never a silent trust", () => {
    const { home } = fixture();
    const dir = join(home, "telos"); mkdirSync(dir, { recursive: true });
    const cedar = [
      'permit (principal == Margin::Agent::"agent-console", action == Action::"invoke", resource is Margin::Capability)',
      "when {",
      '  ["mcp.tool.operately.get_task"].contains(resource.name)',
      "};",
      "",
      'forbid (principal, action, resource)',
      'when { resource.name == "mcp.tool.operately.delete_task" };',
    ].join("\n");
    writeFileSync(join(dir, "agent_profiles.cedar"), cedar);
    const file = join(home, "profiles.json");
    const profile = (tools: string[]): string => JSON.stringify({ apiVersion: 1, kind: "AgentProfiles", profiles: { console: { version: 1, description: "d", agents: { console: { mcp: { grants: [{ server: "operately", tools }] } } } } } });
    const env = { ZERO_MCP: '[{"id":"operately","url":"https://operately.example/mcp"}]', ZERO_AGENT_PROFILES: file, ZERO_AGENT_PROFILE: "console" };
    writeFileSync(file, profile(["get_task"]));
    expect(consoleAgentScope(home, env).grants).toEqual([{ server: "operately", tools: ["get_task"] }]);
    writeFileSync(file, profile(["get_task", "delete_task"]));
    expect(() => consoleAgentScope(home, env)).toThrow(/agents\.console: differs from the policy set - granted but not in the set: "operately\.delete_task"/);
    writeFileSync(file, profile(["list_tasks"]));
    expect(() => consoleAgentScope(home, env)).toThrow(/in the set but not granted: "operately\.get_task"/);
    // ZERO_AGENT_POLICY_SET names the set explicitly; a path that does not exist is the named error.
    expect(() => consoleAgentScope(home, { ...env, ZERO_AGENT_POLICY_SET: join(home, "missing.cedar") })).toThrow(/the Telos policy set at .*missing\.cedar cannot be read/);
    // No set beside the profile file and no variable: the same named error, with the way out in the message.
    const bare = join(home, "bare"); mkdirSync(bare);
    writeFileSync(join(bare, "profiles.json"), profile(["get_task"]));
    expect(() => consoleAgentScope(home, { ...env, ZERO_AGENT_PROFILES: join(bare, "profiles.json") })).toThrow(/cannot be read .*set ZERO_AGENT_POLICY_SET/);
    // A set that does not parse is a named error too.
    writeFileSync(join(dir, "agent_profiles.cedar"), 'permit (principal is Margin::Agent) when { resource.name == "x" };');
    expect(() => consoleAgentScope(home, env)).toThrow(/does not parse: agent profiles cedar: a permit without a profile principal/);
  });

  test("the policy-set check is turned off only by the literal none, with one warning line", () => {
    const { home } = fixture();
    const file = join(home, "profiles.json");
    writeFileSync(file, JSON.stringify({ apiVersion: 1, kind: "AgentProfiles", profiles: { console: { version: 1, description: "test", agents: { console: { mcp: { grants: [{ server: "operately", tools: ["anything"] }] } } } } } }));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const scope = consoleAgentScope(home, { ZERO_MCP: '[{"id":"operately","url":"https://operately.example/mcp"}]', ZERO_AGENT_PROFILES: file, ZERO_AGENT_PROFILE: "console", ZERO_AGENT_POLICY_SET: POLICY_SET_OFF });
      expect(scope.policySet).toBe("off");
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0]![0])).toContain("policy set check is OFF (ZERO_AGENT_POLICY_SET=none)");
    } finally { warn.mockRestore(); }
  });
}
