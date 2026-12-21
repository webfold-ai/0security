import { describe, expect, test } from "vitest";
import type { McpLazyView, McpToolHost } from "./mcp-host.js";
import type { ToolDefinition } from "./types.js";
import { filterMcpServerConfigs, grantAllowsServer, grantAllowsTool, parseMcpGrants, scopeMcpHost } from "./mcp-scope.js";

const def = (name: string): ToolDefinition => ({ name, description: "", parameters: {} });

function fakeHost(tools: string[], lazy?: { index: string[]; loaded: string[] }) {
  const calls: string[] = [];
  const loaded: string[] = [];
  const host: McpToolHost = {
    registeredTools: () => tools.map(def),
    toolGateFlags: name => (tools.includes(name) ? { networkCapable: true, readOnly: false } : undefined),
    callTool: async (name) => { calls.push(name); return { success: true, output: { text: name } }; },
    closeAll: async () => undefined,
    ...(lazy ? {
      lazyServers: (): McpLazyView => ({ index: lazy.index.map(def), loaded: new Set(lazy.loaded) }),
      loadServer: async (name: string) => { loaded.push(name); return { ok: true, message: name }; },
    } : {}),
  };
  return { host, calls, loaded };
}

describe("parseMcpGrants", () => {
  test("parses server-wide and tool-limited grants", () => {
    expect(parseMcpGrants([{ server: "operately" }, { server: "netbird", tools: ["list_peers"] }])).toEqual([
      { server: "operately" },
      { server: "netbird", tools: ["list_peers"] },
    ]);
  });
  test("refuses an unknown field, a duplicate server and an empty tool list", () => {
    expect(() => parseMcpGrants([{ server: "operately", extra: true }])).toThrow(/unknown field "extra"/);
    expect(() => parseMcpGrants([{ server: "operately" }, { server: "operately", tools: ["x"] }])).toThrow(/duplicate server/);
    expect(() => parseMcpGrants([{ server: "operately", tools: [] }])).toThrow(/non-empty array/);
  });
  test("refuses an unsafe server id", () => {
    expect(() => parseMcpGrants([{ server: "bad server" }])).toThrow(/safe MCP server id/);
  });
});

describe("grant matching", () => {
  test("a server-wide grant allows every tool of that server only", () => {
    const grants = parseMcpGrants([{ server: "operately" }]);
    expect(grantAllowsTool(grants, "mcp__operately__get_task")).toBe(true);
    expect(grantAllowsTool(grants, "mcp__netbird__list_peers")).toBe(false);
    expect(grantAllowsTool(grants, "bash")).toBe(false);
    expect(grantAllowsServer(grants, "operately")).toBe(true);
    expect(grantAllowsServer(grants, "netbird")).toBe(false);
  });
  test("a tool-limited grant allows only the named tools", () => {
    const grants = parseMcpGrants([{ server: "operately", tools: ["get_task"] }]);
    expect(grantAllowsTool(grants, "mcp__operately__get_task")).toBe(true);
    expect(grantAllowsTool(grants, "mcp__operately__delete_task")).toBe(false);
  });
});

describe("scopeMcpHost", () => {
  test("default deny: no grant exposes and calls no tool", async () => {
    const { host } = fakeHost(["mcp__operately__get_task"]);
    const scoped = scopeMcpHost(host, []);
    expect(scoped.registeredTools()).toEqual([]);
    expect(scoped.toolGateFlags?.("mcp__operately__get_task")).toBeUndefined();
    await expect(scoped.callTool("mcp__operately__get_task", {})).resolves.toMatchObject({ success: false, error: /not granted/ });
  });

  test("a granted server is visible and callable, an ungranted one is not", async () => {
    const { host, calls } = fakeHost(["mcp__operately__get_task", "mcp__netbird__list_peers"]);
    const scoped = scopeMcpHost(host, parseMcpGrants([{ server: "operately" }]), 'agent "code"');
    expect(scoped.registeredTools().map(tool => tool.name)).toEqual(["mcp__operately__get_task"]);
    await expect(scoped.callTool("mcp__operately__get_task", {})).resolves.toMatchObject({ success: true });
    await expect(scoped.callTool("mcp__netbird__list_peers", {})).resolves.toMatchObject({ success: false, error: /not granted to agent "code"/ });
    expect(calls).toEqual(["mcp__operately__get_task"]);
  });

  test("a tool-limited grant hides the server's other tools", () => {
    const { host } = fakeHost(["mcp__operately__get_task", "mcp__operately__delete_task"]);
    const scoped = scopeMcpHost(host, parseMcpGrants([{ server: "operately", tools: ["get_task"] }]));
    expect(scoped.registeredTools().map(tool => tool.name)).toEqual(["mcp__operately__get_task"]);
  });

  test("a lazy host filters its index, its loaded set and its loadServer", async () => {
    const { host, loaded } = fakeHost([], { index: ["mcp__operately", "mcp__netbird"], loaded: ["mcp__operately__get_task", "mcp__netbird__list_peers"] });
    const scoped = scopeMcpHost(host, parseMcpGrants([{ server: "operately" }]));
    expect(scoped.lazyServers?.().index.map(tool => tool.name)).toEqual(["mcp__operately"]);
    expect([...scoped.lazyServers?.().loaded ?? []]).toEqual(["mcp__operately__get_task"]);
    await expect(scoped.loadServer?.("mcp__netbird")).resolves.toMatchObject({ ok: false, message: /not granted/ });
    await expect(scoped.loadServer?.("mcp__operately")).resolves.toMatchObject({ ok: true });
    expect(loaded).toEqual(["mcp__operately"]);
  });
});

test("filterMcpServerConfigs keeps only granted servers, in order", () => {
  const configs = [
    { id: "nexus", url: "https://nexus.example/mcp" },
    { id: "operately", url: "https://projects.example/mcp" },
    { id: "netbird", url: "https://netbird.example/mcp" },
  ] as const;
  expect(filterMcpServerConfigs(configs, parseMcpGrants([{ server: "operately" }, { server: "nexus" }])).map(config => config.id)).toEqual(["nexus", "operately"]);
  expect(filterMcpServerConfigs(configs, [])).toEqual([]);
});
