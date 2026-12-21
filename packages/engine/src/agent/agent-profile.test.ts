import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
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
        console: { mcp: { groups: ["tracker", "memory"] }, approval: { policy: "ask", timeoutSeconds: 60 }, sandbox: { execution: "local", network: true } },
        code: { mcp: { grants: [{ server: "nexus" }] } },
      },
    },
  },
} as const;

const knownServers = ["operately", "telos-bridge", "nexus", "netbird"];

describe("parseAgentProfiles", () => {
  test("resolves groups and direct grants into one row", () => {
    const set = parseAgentProfiles(doc, { knownServers });
    const row = resolveAgentProfile(set, "console", "console");
    expect(row.grants).toEqual([{ server: "operately" }, { server: "telos-bridge", tools: ["memory_recall"] }]);
    expect(row.approval).toEqual({ policy: "ask", timeoutSeconds: 60 });
    expect(row.sandbox).toEqual({ execution: "local", network: true });
  });

  test("a missing agent row is default deny, with approval denied and a deny timeout", () => {
    const row = resolveAgentProfile(parseAgentProfiles(doc, { knownServers }), "console", "unknown-agent");
    expect(row.grants).toEqual([]);
    expect(row.approval).toEqual({ policy: "deny", timeoutSeconds: DEFAULT_APPROVAL_TIMEOUT_SECONDS });
  });

  test("an unknown profile is refused, not defaulted", () => {
    expect(() => resolveAgentProfile(parseAgentProfiles(doc, { knownServers }), "nope", "console")).toThrow(/Unknown agent profile "nope"/);
  });

  test("an unknown field is refused", () => {
    expect(() => parseAgentProfiles({ ...doc, surprise: true }, { knownServers })).toThrow(/surprise/);
    expect(() => parseAgentProfiles({ ...doc, profiles: { console: { ...doc.profiles.console, agents: { console: { mcp: { groups: ["tracker"], sandbox: true } } } } } }, { knownServers })).toThrow(/sandbox/);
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

  test("the committed profile file parses against the deployed servers", () => {
    const file = new URL("../../../../config/agent-profiles.v1.json", import.meta.url);
    const text = readFileSync(file, "utf8");
    const set = parseAgentProfilesJson(text, { knownServers: ["nexus", "operately", "netbird", "pangolin", "telos-bridge"] });
    const row = resolveAgentProfile(set, "console", "console");
    // The assignment table itself: a row that gains, loses or widens a server fails here.
    expect(row.grants.map(grant => grant.server)).toEqual(["nexus", "operately", "telos-bridge", "pangolin", "netbird"]);
    expect(row.grants.find(grant => grant.server === "netbird")!.tools!.every(tool => /^(get|list)_/.test(tool))).toBe(true);
    // Setup keys enroll peers: an infra read never needs them.
    expect(row.grants.find(grant => grant.server === "netbird")!.tools!.some(tool => /setup_key/.test(tool))).toBe(false);
    expect(row.grants.find(grant => grant.server === "nexus")!.tools).toEqual(["list_projects", "list_tasks", "get_task"]);
    expect(row.grants.find(grant => grant.server === "pangolin")!.tools).toHaveLength(6);
    expect(row.grants.find(grant => grant.server === "operately")!.tools!.some(tool => /^(delete_|create_space$|update_account$)/.test(tool))).toBe(false);
    expect(resolveAgentProfile(set, "console", "an-unknown-agent").grants).toEqual([]);
  });
});
