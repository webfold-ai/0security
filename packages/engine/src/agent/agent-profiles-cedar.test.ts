/**
 * The Telos policy set as the profile table's source of record (Orca item
 * orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR, slice P2 of the 0sec/Strix port).
 *
 * What these tests prove, each by measurement on the committed files:
 *  - the pinned Cedar copy parses, strictly (a block of another shape is an error);
 *  - the committed profile file IS the render of the pinned copy, byte for byte
 *    (STALENESS: a grant edited in either file without regenerating the other is red);
 *  - the per-profile counts are the table's (console 94, code 42, security 39,
 *    discovery 37, verify 41, report 51) - the count-only probe of the deployed rows;
 *  - the loader refuses, at load, a file that differs from the set in either direction.
 */
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { parseAgentProfilesJson, resolveAgentProfile } from "./agent-profile.js";
import {
  GENERATED_APPROVAL,
  PROFILE_FILE_PATH,
  PROFILE_SET_PATH,
  grantsFromProfileSet,
  parseAgentProfilesCedar,
  profileSetCounts,
  renderAgentProfilesFile,
} from "./agent-profiles-cedar.js";

const CEDAR = readFileSync(new URL(`../../../../${PROFILE_SET_PATH}`, import.meta.url), "utf8");
const COMMITTED = readFileSync(new URL(`../../../../${PROFILE_FILE_PATH}`, import.meta.url), "utf8");

/** One permit in the generated shape, for the parser's negatives. */
function permit(profile: string, entries: string[]): string {
  return `permit (\n  principal == Margin::Agent::"agent-${profile}",\n  action == Action::"invoke",\n  resource is Margin::Capability\n)\nwhen {\n  [\n${entries.map(entry => `    "mcp.tool.${entry}"`).join(",\n")}\n  ].contains(resource.name)\n};\n`;
}

const KNOWN_SERVERS = ["nexus", "operately", "telos-bridge", "pangolin", "netbird"];

describe("parseAgentProfilesCedar", () => {
  test("the pinned Telos set parses to six profiles, in permit order, with the table's counts", () => {
    const sets = parseAgentProfilesCedar(CEDAR);
    expect([...sets.keys()]).toEqual(["console", "code", "security", "discovery", "verify", "report"]);
    expect(profileSetCounts(sets)).toEqual({ console: 94, code: 42, security: 39, discovery: 37, verify: 41, report: 51 });
    // The forbid block is not a grant: the destructive memory tool is in no profile's set.
    for (const tools of sets.values()) expect(tools.has("telos-bridge.memory_forget")).toBe(false);
    expect(CEDAR).toContain('resource.name == "mcp.tool.telos-bridge.memory_forget"');
  });

  test("one grant per server in order of first appearance, the server's tools in the set's order", () => {
    const sets = parseAgentProfilesCedar(CEDAR);
    const console = sets.get("console")!;
    expect(grantsFromProfileSet(console).map(grant => [grant.server, grant.tools.length])).toEqual([
      ["nexus", 3], ["operately", 49], ["telos-bridge", 5], ["pangolin", 6], ["netbird", 31],
    ]);
    expect(grantsFromProfileSet(["a.x", "b.y", "a.z"])).toEqual([{ server: "a", tools: ["x", "z"] }, { server: "b", tools: ["y"] }]);
  });

  test("a permit of another shape is an error, never a shorter list", () => {
    const good = permit("code", ["nexus.list_tasks"]);
    expect([...parseAgentProfilesCedar(good).get("code")!]).toEqual(["nexus.list_tasks"]);
    expect(() => parseAgentProfilesCedar(good.replace('principal == Margin::Agent::"agent-code"', 'principal is Margin::Agent'))).toThrow(/without a profile principal/);
    expect(() => parseAgentProfilesCedar('permit (\n  principal == Margin::Agent::"agent-code\n)')).toThrow(/unterminated profile principal/);
    expect(() => parseAgentProfilesCedar(good.replace('agent-code"', "agent-code"))).toThrow(/not a safe profile id/);
    expect(() => parseAgentProfilesCedar(good.replace("].contains(resource.name)", "].contains(other)"))).toThrow(/no generated tool list/);
    expect(() => parseAgentProfilesCedar(good.replace('"mcp.tool.nexus.list_tasks"', '"mcp.other.nexus.list_tasks"'))).toThrow(/non-resource entry in the code tool list/);
    expect(() => parseAgentProfilesCedar(good.replace('"mcp.tool.nexus.list_tasks"', '"mcp.tool.Nexus!.list_tasks"'))).toThrow(/not a safe MCP server id/);
    expect(() => parseAgentProfilesCedar(good.replace('"mcp.tool.nexus.list_tasks"', ""))).toThrow(/grants nothing/);
    expect(() => parseAgentProfilesCedar(permit("code", ["nexus.list_tasks", "nexus.list_tasks"]))).toThrow(/duplicate entry in the code tool list/);
    expect(() => parseAgentProfilesCedar(`${good}${permit("code", ["nexus.get_task"])}`)).toThrow(/second permit for code/);
    expect(() => parseAgentProfilesCedar("// only comments\n")).toThrow(/no profile permit/);
  });
});

describe("the committed profile file", () => {
  const sets = parseAgentProfilesCedar(CEDAR);

  test("is the render of the pinned Telos set, byte for byte (stale means regenerate)", () => {
    expect(renderAgentProfilesFile(sets)).toBe(COMMITTED);
  });

  test("carries the generated shape: one profile, direct grants, the approval row that denies on timeout", () => {
    const file = JSON.parse(COMMITTED) as { groups?: unknown; profiles: { console: { description: string; agents: Record<string, { mcp: { grants?: unknown[]; groups?: unknown[] }; approval: unknown }> } } };
    expect(file.groups).toBeUndefined();
    expect(Object.keys(file.profiles)).toEqual(["console"]);
    expect(file.profiles.console.description).toContain(PROFILE_SET_PATH);
    expect(file.profiles.console.description).toContain("never edit by hand");
    expect(Object.keys(file.profiles.console.agents)).toEqual([...sets.keys()]);
    for (const [agent, row] of Object.entries(file.profiles.console.agents)) {
      expect(row.mcp.groups, agent).toBeUndefined();
      expect(row.approval, agent).toEqual({ ...GENERATED_APPROVAL });
      expect(row.approval, agent).toEqual({ policy: "ask", timeoutSeconds: 300 });
    }
  });

  test("goes stale the moment either file is edited without the other (mutation control, both directions)", () => {
    // A grant edited in Telos (the pinned copy) without regenerating: the render moves, the file does not.
    const cedarWidened = CEDAR.replace('    "mcp.tool.nexus.list_tasks",\n', '    "mcp.tool.nexus.list_tasks",\n    "mcp.tool.nexus.delete_task",\n');
    expect(cedarWidened).not.toBe(CEDAR);
    const widened = parseAgentProfilesCedar(cedarWidened);
    expect(widened.get("console")!.size).toBe(95);
    const regenerated = renderAgentProfilesFile(widened);
    expect(regenerated).not.toBe(COMMITTED);
    // Regenerating is the only edit that makes the file current against the widened set: the
    // regenerated text loads against it, the stale committed text is refused at load.
    expect(() => parseAgentProfilesJson(regenerated, { knownServers: KNOWN_SERVERS, policySets: widened })).not.toThrow();
    expect(() => parseAgentProfilesJson(COMMITTED, { knownServers: KNOWN_SERVERS, policySets: widened })).toThrow(/agents\.console: differs from the policy set/);
    // A hand edit to the committed file without the set: the file moves, the render does not.
    const handEdited = COMMITTED.replace('"list_tasks",\n', '"list_tasks",\n          "delete_task",\n');
    expect(handEdited).not.toBe(COMMITTED);
    expect(renderAgentProfilesFile(sets)).not.toBe(handEdited);
    expect(() => parseAgentProfilesJson(handEdited, { knownServers: KNOWN_SERVERS, policySets: sets })).toThrow(/agents\.console: differs from the policy set/);
  });

  test("loads with the set as the policy of record, and every granted tool resolves", () => {
    const set = parseAgentProfilesJson(COMMITTED, { knownServers: KNOWN_SERVERS, policySets: sets });
    const profile = set.profiles.get("console")!;
    expect([...profile.agents.keys()]).toEqual([...sets.keys()]);
    let total = 0;
    for (const [agent, tools] of sets) {
      const row = resolveAgentProfile(set, "console", agent);
      const granted = row.grants.flatMap(grant => (grant.tools ?? []).map(tool => `${grant.server}.${tool}`));
      expect(granted, agent).toEqual([...tools]);
      total += granted.length;
    }
    expect(total).toBe(94 + 42 + 39 + 37 + 41 + 51);
    expect(resolveAgentProfile(set, "console", "an-unknown-agent")).toMatchObject({ grants: [], approval: { policy: "deny" } });
  });

  test("is refused at load when it differs from the set: a row, a grant, a missing tool, a server-wide grant, a missing row", () => {
    const file = JSON.parse(COMMITTED);
    const clone = (): typeof file => structuredClone(file);
    const load = (value: unknown): string => {
      try {
        parseAgentProfilesJson(JSON.stringify(value), { knownServers: KNOWN_SERVERS, policySets: sets });
        return "";
      } catch (error) {
        return error instanceof Error ? error.message : String(error);
      }
    };
    const extraRow = clone();
    extraRow.profiles.console.agents.intern = { mcp: { grants: [{ server: "nexus", tools: ["list_tasks"] }] }, approval: { policy: "ask", timeoutSeconds: 300 } };
    expect(load(extraRow)).toMatch(/agents\.intern: not carried by the policy set/);

    const extraGrant = clone();
    extraGrant.profiles.console.agents.code.mcp.grants[0].tools.push("delete_task");
    expect(load(extraGrant)).toMatch(/agents\.code: differs from the policy set - granted but not in the set: "nexus\.delete_task"; in the set but not granted: none/);

    const missingTool = clone();
    missingTool.profiles.console.agents.verify.mcp.grants[0].tools.splice(0, 1);
    expect(load(missingTool)).toMatch(/agents\.verify: differs from the policy set - granted but not in the set: none; in the set but not granted: "operately\.get_current_company"/);

    const serverWide = clone();
    serverWide.profiles.console.agents.discovery.mcp.grants = [{ server: "netbird" }];
    expect(load(serverWide)).toMatch(/agents\.discovery: a server-wide grant on "netbird" cannot be checked against the policy set/);

    const missingRow = clone();
    delete missingRow.profiles.console.agents.report;
    expect(load(missingRow)).toMatch(/the policy set carries agent "report" with no row in the file/);

    // The same edits load WITHOUT a policy set: the check is what the set adds.
    expect(() => parseAgentProfilesJson(JSON.stringify(extraGrant), { knownServers: KNOWN_SERVERS })).not.toThrow();
  });
});
