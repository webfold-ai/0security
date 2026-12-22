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
        console: { mcp: { groups: ["tracker", "memory"] }, approval: { policy: "ask", timeoutSeconds: 60 } },
        code: { mcp: { grants: [{ server: "nexus" }] } },
      },
    },
  },
} as const;

const knownServers = ["operately", "telos-bridge", "nexus", "netbird"];

// The committed assignment table, pinned in full: every agent row and every
// server/tool grant. A row that gains, loses or widens anything fails here.
const NEXUS_REPO = ["list_projects", "list_tasks", "get_task"];
const OPERATELY_READ = ["get_current_company", "get_me", "list_people", "get_person", "list_spaces", "get_space", "list_projects", "get_project", "get_milestone", "list_milestone_tasks", "list_project_discussions", "get_project_discussion", "list_project_check_ins", "get_project_check_in", "list_goals", "list_project_contributors", "list_goal_discussions", "list_goal_check_ins", "get_goal", "get_goal_check_in", "list_tasks", "get_task", "list_space_discussions", "list_task_statuses", "get_space_discussion", "search", "search_full_text", "list_docs_and_files", "get_document", "get_file", "get_link", "search_docs_and_files", "list_document_versions", "get_document_version", "fetch", "list_project_templates", "get_project_template", "get_project_template_discussion", "list_project_template_comments"];
const OPERATELY_WRITE = ["create_task", "update_task_name", "update_task_description", "update_task_status", "update_task_due_date", "update_task_assignee", "update_task_milestone", "create_comment", "create_project_check_in", "create_goal_check_in"];
const MEMORY = ["memory_recall", "memory_record"];
const POLICY = ["policy_check", "receipt_list"];
const ORCA = ["orca_status"];
const PANGOLIN = ["pangolin_orgs", "pangolin_resources", "pangolin_roles", "pangolin_sites", "pangolin_targets", "pangolin_users"];
const NETBIRD = ["get_account", "get_current_user", "get_dns_record", "get_dns_settings", "get_dns_zone", "get_group", "get_nameserver_group", "get_network", "get_network_resource", "get_network_router", "get_peer", "get_policy", "get_posture_check", "get_route", "list_accessible_peers", "list_all_network_routers", "list_audit_events", "list_countries", "list_country_cities", "list_dns_records", "list_dns_zones", "list_groups", "list_nameserver_groups", "list_network_resources", "list_network_routers", "list_networks", "list_peers", "list_policies", "list_posture_checks", "list_routes", "list_users"];
const EXPECTED_ROWS: Record<string, Array<[string, string[]]>> = {
  console: [["nexus", NEXUS_REPO], ["operately", [...OPERATELY_READ, ...OPERATELY_WRITE]], ["telos-bridge", [...MEMORY, ...POLICY, ...ORCA]], ["pangolin", PANGOLIN], ["netbird", NETBIRD]],
  code: [["nexus", NEXUS_REPO], ["operately", OPERATELY_READ]],
  security: [["pangolin", PANGOLIN], ["netbird", NETBIRD], ["telos-bridge", POLICY]],
  discovery: [["pangolin", PANGOLIN], ["netbird", NETBIRD]],
  verify: [["operately", OPERATELY_READ], ["telos-bridge", POLICY]],
  report: [["operately", [...OPERATELY_READ, ...OPERATELY_WRITE]], ["telos-bridge", POLICY]],
};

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

  test("the committed profile file pins every agent row and every server/tool grant", () => {
    const file = new URL("../../../../config/agent-profiles.v1.json", import.meta.url);
    const text = readFileSync(file, "utf8");
    const set = parseAgentProfilesJson(text, { knownServers: ["nexus", "operately", "netbird", "pangolin", "telos-bridge"] });
    const profile = set.profiles.get("console")!;
    // No extra row: an agent added to the file without a reviewed expectation fails.
    expect([...profile.agents.keys()].sort()).toEqual(Object.keys(EXPECTED_ROWS).sort());
    for (const [agent, expected] of Object.entries(EXPECTED_ROWS)) {
      const row = resolveAgentProfile(set, "console", agent);
      expect(row.grants.map(grant => [grant.server, grant.tools]), agent).toEqual(expected);
      expect(row.approval, agent).toEqual({ policy: "ask", timeoutSeconds: 300 });
    }
    expect(resolveAgentProfile(set, "console", "an-unknown-agent")).toMatchObject({ grants: [], approval: { policy: "deny" } });
  });
});
