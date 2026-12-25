import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { parseAgentProfilesCedar, PROFILE_FILE_PATH, PROFILE_SET_PATH } from "./agent-profiles-cedar.js";
import { DEFAULT_APPROVAL_TIMEOUT_SECONDS, parseAgentProfiles, parseAgentProfilesJson, resolveAgentProfile } from "./agent-profile.js";

const doc = {
  apiVersion: 1,
  kind: "AgentProfiles",
  groups: {
    tracker: [{ server: "operately" }],
    memory: [{ server: "telos-bridge", tools: ["memory_recall"] }],
  },
  profiles: {
    console: {
      version: 1,
      description: "test profile",
      agents: {
        console: { mcp: { groups: ["tracker", "memory"] }, approval: { policy: "ask", timeoutSeconds: 60 } },
        code: { mcp: { grants: [{ server: "nexus" }] } },
      },
    },
  },
} as const;

const knownServers = ["operately", "telos-bridge", "nexus", "netbird"];

// The assignment table is NOT restated here: its grants live in the Telos policy
// set (config/telos/agent_profiles.cedar, the pinned copy of webfold-ai/telos
// telos-policy/policies/cedar/agent_profiles.cedar) and the committed file is its
// render. Only the table's per-row tool counts are stated, as the count-only probe
// (docs/0sec-strix-port.md row 1).
const TABLE_COUNTS = { console: 94, code: 42, security: 39, discovery: 37, verify: 41, report: 51 } as const;

describe("parseAgentProfiles", () => {
  test("resolves groups and direct grants into one row", () => {
    const set = parseAgentProfiles(doc, { knownServers });
    const row = resolveAgentProfile(set, "console", "console");
    expect(row.grants).toEqual([{ server: "operately" }, { server: "telos-bridge", tools: ["memory_recall"] }]);
    expect(row.approval).toEqual({ policy: "ask", timeoutSeconds: 60 });
  });

  test("a missing agent row is default deny, with approval denied and a deny timeout", () => {
    const row = resolveAgentProfile(parseAgentProfiles(doc, { knownServers }), "console", "unknown-agent");
    expect(row.grants).toEqual([]);
    expect(row.approval).toEqual({ policy: "deny", timeoutSeconds: DEFAULT_APPROVAL_TIMEOUT_SECONDS });
  });

  test("an unknown profile is refused, not defaulted", () => {
    expect(() => resolveAgentProfile(parseAgentProfiles(doc, { knownServers }), "nope", "console")).toThrow(/Unknown agent profile "nope"/);
  });

  test("an unknown field is refused, including the removed sandbox block", () => {
    expect(() => parseAgentProfiles({ ...doc, surprise: true }, { knownServers })).toThrow(/surprise/);
    expect(() => parseAgentProfiles({ ...doc, profiles: { console: { ...doc.profiles.console, agents: { console: { mcp: { groups: ["tracker"], sandbox: true } } } } } }, { knownServers })).toThrow(/sandbox/);
    expect(() => parseAgentProfiles({ ...doc, profiles: { console: { ...doc.profiles.console, agents: { console: { sandbox: { execution: "local", network: true } } } } } }, { knownServers })).toThrow(/sandbox/);
  });

  test("an unknown MCP server or tool is refused", () => {
    expect(() => parseAgentProfiles(doc, { knownServers: ["nexus"] })).toThrow(/unknown MCP server "operately"/);
    expect(() => parseAgentProfiles(doc, { knownServers, knownTools: { "telos-bridge": ["memory_record"] } })).toThrow(/does not advertise tool "memory_recall"/);
  });

  test("an unknown group is refused and overlapping grants union", () => {
    const unknownGroup = { ...doc, profiles: { console: { ...doc.profiles.console, agents: { console: { mcp: { groups: ["ghost"] } } } } } };
    expect(() => parseAgentProfiles(unknownGroup, { knownServers })).toThrow(/unknown MCP group "ghost"/);
    const twice = { ...doc, groups: { a: [{ server: "operately", tools: ["get_task"] }], b: [{ server: "operately", tools: ["list_tasks", "get_task"] }] }, profiles: { console: { ...doc.profiles.console, agents: { console: { mcp: { groups: ["a", "b"] } } } } } };
    expect(resolveAgentProfile(parseAgentProfiles(twice, { knownServers }), "console", "console").grants).toEqual([{ server: "operately", tools: ["get_task", "list_tasks"] }]);
  });

  test("the committed profile file is the Telos policy set rendered: every row equals its set and carries the table's count", () => {
    const cedar = readFileSync(new URL(`../../../../${PROFILE_SET_PATH}`, import.meta.url), "utf8");
    const sets = parseAgentProfilesCedar(cedar);
    const text = readFileSync(new URL(`../../../../${PROFILE_FILE_PATH}`, import.meta.url), "utf8");
    // Loaded WITH the set as the policy of record: a difference in either direction is refused here.
    const set = parseAgentProfilesJson(text, { knownServers: ["nexus", "operately", "netbird", "pangolin", "telos-bridge"], policySets: sets });
    const profile = set.profiles.get("console")!;
    // No extra row, no missing row, the permit order: an agent added to either file without the other fails.
    expect([...profile.agents.keys()]).toEqual([...sets.keys()]);
    for (const [agent, tools] of sets) {
      const row = resolveAgentProfile(set, "console", agent);
      const granted = row.grants.flatMap(grant => (grant.tools ?? []).map(tool => `${grant.server}.${tool}`));
      expect(granted, agent).toEqual([...tools]);
      expect(row.grants.every(grant => grant.tools !== undefined), agent).toBe(true);
      expect(tools.size, agent).toBe(TABLE_COUNTS[agent as keyof typeof TABLE_COUNTS]);
      expect(row.approval, agent).toEqual({ policy: "ask", timeoutSeconds: 300 });
    }
    expect(resolveAgentProfile(set, "console", "an-unknown-agent")).toMatchObject({ grants: [], approval: { policy: "deny" } });
  });
});

describe("parseAgentProfiles with a policy set (the Telos set as the policy of record)", () => {
  const sets = parseAgentProfilesCedar([
    'permit (principal == Margin::Agent::"agent-console", action == Action::"invoke", resource is Margin::Capability)',
    "when {",
    '  ["mcp.tool.operately.get_task", "mcp.tool.nexus.list_tasks"].contains(resource.name)',
    "};",
    'permit (principal == Margin::Agent::"agent-code", action == Action::"invoke", resource is Margin::Capability)',
    "when {",
    '  ["mcp.tool.nexus.list_tasks"].contains(resource.name)',
    "};",
  ].join("\n"));
  type LoadOptions = Parameters<typeof parseAgentProfiles>[1];
  const file = (agents: Record<string, { mcp: { grants: unknown[] } }>): unknown => ({ apiVersion: 1, kind: "AgentProfiles", profiles: { console: { version: 1, description: "d", agents } } });
  const row = (grants: unknown[], agent = "console") => file({ [agent]: { mcp: { grants } } });
  const load = (value: unknown, options: LoadOptions = { policySets: sets }): unknown => {
    try { parseAgentProfiles(value, options); return "loaded"; } catch (error) { return error instanceof Error ? error.message : String(error); }
  };

  test("a file whose rows are exactly the set loads, whether the grants are direct or grouped; the resolved set is what is compared", () => {
    const consoleRow = { mcp: { grants: [{ server: "operately", tools: ["get_task"] }, { server: "nexus", tools: ["list_tasks"] }] } };
    const codeRow = { mcp: { grants: [{ server: "nexus", tools: ["list_tasks"] }] } };
    expect(load(file({ console: consoleRow, code: codeRow }))).toBe("loaded");
    // The same grants through the file's groups section: the loader expands them before the check.
    const grouped = {
      apiVersion: 1,
      kind: "AgentProfiles",
      groups: { a: [{ server: "operately", tools: ["get_task"] }], b: [{ server: "nexus", tools: ["list_tasks"] }] },
      profiles: { console: { version: 1, description: "d", agents: { console: { mcp: { groups: ["a", "b"] } }, code: codeRow } } },
    };
    expect(load(grouped)).toBe("loaded");
    expect(load(file({ console: consoleRow, code: { mcp: { grants: [{ server: "operately", tools: ["get_task"] }] } } }))).toMatch(/agents\.code: differs from the policy set - granted but not in the set: "operately\.get_task"; in the set but not granted: "nexus\.list_tasks"/);
  });

  test("a row or a grant the set does not carry is refused, and so are a server-wide grant and a set profile with no row", () => {
    expect(load(row([{ server: "nexus", tools: ["list_tasks"] }], "intern"))).toMatch(/agents\.intern: not carried by the policy set \(known: console, code\)/);
    expect(load(row([{ server: "operately", tools: ["get_task", "delete_task"] }, { server: "nexus", tools: ["list_tasks"] }]))).toMatch(/granted but not in the set: "operately\.delete_task"; in the set but not granted: none/);
    expect(load(row([{ server: "operately" }, { server: "nexus", tools: ["list_tasks"] }]))).toMatch(/a server-wide grant on "operately" cannot be checked against the policy set/);
    const both = file({
      console: { mcp: { grants: [{ server: "operately", tools: ["get_task"] }, { server: "nexus", tools: ["list_tasks"] }] } },
      code: { mcp: { grants: [{ server: "nexus", tools: ["list_tasks"] }] } },
    });
    expect(load(both)).toBe("loaded");
    expect(load(file({ console: { mcp: { grants: [{ server: "operately", tools: ["get_task"] }, { server: "nexus", tools: ["list_tasks"] }] } } }))).toMatch(/the policy set carries agent "code" with no row in the file/);
  });

  test("without a policy set the loader is unchanged: the file alone, strict as before", () => {
    expect(load(row([{ server: "nexus", tools: ["list_tasks"] }], "intern"), { policySets: undefined })).toBe("loaded");
  });
});
