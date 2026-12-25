/**
 * The Telos policy set as the profile table's source of record (Orca item
 * orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR, slice P2 of the 0sec/Strix
 * port; the distillation table is webfold-ai/telos `docs/0sec-strix-port.md`).
 *
 * `telos-policy/policies/cedar/agent_profiles.cedar` in webfold-ai/telos is the
 * ONE definition of which MCP tools each agent may use: one permit per profile,
 * the tool list as the policy's own text (`[ "mcp.tool.{server}.{tool}", ...
 * ].contains(resource.name)`), Cedar's default deny behind all of it. This
 * repository consumes it twice:
 *
 *   - `config/telos/agent_profiles.cedar` is a byte-identical pinned copy of that
 *     file, re-pinned in the same review that edits it (`config/telos/README.md`).
 *   - `config/agent-profiles.v1.json` is RENDERED from the pinned copy by
 *     `pnpm profiles:render --write` and never edited by hand; the staleness test
 *     (`agent-profiles-cedar.test.ts`) re-renders and compares byte for byte, and
 *     `pnpm profiles:check` is the command-line form of the same check.
 *   - at load, the console hands the parsed set to `parseAgentProfiles`
 *     (`policySets`), so a row or a grant the set does not carry is refused with a
 *     named error before any agent runs.
 *
 * The extraction below mirrors the Rust drift test's (`telos-policy/tests/
 * agent_profiles.rs`, `cedar_grants`) marker for marker, so the two repositories
 * read the same text the same way: a permit block is split on `permit (`, its
 * profile is the `Margin::Agent::"agent-{profile}"` principal, and its grants are
 * the quoted `mcp.tool.` entries of the `[ ... ].contains(resource.name)` list.
 * A block of any other shape is an error, never a shorter list.
 */

import { DEFAULT_APPROVAL_TIMEOUT_SECONDS } from "./agent-profile.js";
import { isSafeMcpServerId } from "./mcp-adapt.js";

/** `profile -> {"server.tool"}`, the Cedar set's grants. */
export type AgentProfileSets = ReadonlyMap<string, ReadonlySet<string>>;

/** Where the pinned copy lives in this repository, relative to its root. */
export const PROFILE_SET_PATH = "config/telos/agent_profiles.cedar";
/** The generated profile file, relative to the repository root. */
export const PROFILE_FILE_PATH = "config/agent-profiles.v1.json";
/** The file of record the pinned copy is byte-identical to. */
export const PROFILE_SET_SOURCE = Object.freeze({
  repo: "webfold-ai/telos",
  path: "telos-policy/policies/cedar/agent_profiles.cedar",
  table: "docs/0sec-strix-port.md",
});

const PRINCIPAL_MARKER = 'principal == Margin::Agent::"agent-';
const LIST_MARKER = "].contains(resource.name)";
/** `"mcp.tool.{server}.{tool}"`: the first dot after the prefix ends the server id (the Telos naming convention,
 * `resource_name(server, tool)`); a server id carries no dot, a tool name may. */
const RESOURCE_ENTRY = /^"mcp\.tool\.([^."]+)\.([^"]+)"$/;

/**
 * Parse the profile set from the Cedar text. Strict: a permit without the
 * profile principal, without the generated tool list, with an entry that is not
 * a `mcp.tool.{server}.{tool}` resource, with an empty list, with a duplicate
 * entry, or a second permit for one profile is an error naming the profile. The `forbid` block is not a
 * grant and is not read: an ungranted tool is refused by default deny already.
 */
export function parseAgentProfilesCedar(text: string): AgentProfileSets {
  const sets = new Map<string, ReadonlySet<string>>();
  for (const block of text.split("permit (").slice(1)) {
    const at = block.indexOf(PRINCIPAL_MARKER);
    if (at < 0) throw new Error("agent profiles cedar: a permit without a profile principal (Margin::Agent::\"agent-{profile}\")");
    const rest = block.slice(at + PRINCIPAL_MARKER.length);
    const end = rest.indexOf('"');
    if (end < 0) throw new Error("agent profiles cedar: an unterminated profile principal id");
    const profile = rest.slice(0, end);
    if (!isSafeMcpServerId(profile)) throw new Error(`agent profiles cedar: "${profile}" is not a safe profile id`);
    const marker = block.indexOf(LIST_MARKER);
    if (marker < 0) throw new Error(`agent profiles cedar: the ${profile} permit has no generated tool list ([ ... ].contains(resource.name))`);
    const head = block.slice(0, marker);
    const open = head.lastIndexOf("[");
    if (open < 0) throw new Error(`agent profiles cedar: the ${profile} tool list has no opening bracket`);
    const tools = new Set<string>();
    for (const item of head.slice(open + 1).split(",")) {
      const entry = item.trim();
      if (!entry) continue;
      const match = RESOURCE_ENTRY.exec(entry);
      if (!match) throw new Error(`agent profiles cedar: a non-resource entry in the ${profile} tool list: ${entry}`);
      const [, server, tool] = match;
      if (!isSafeMcpServerId(server)) throw new Error(`agent profiles cedar: "${server}" is not a safe MCP server id (${profile})`);
      const resource = `${server}.${tool}`;
      if (tools.has(resource)) throw new Error(`agent profiles cedar: a duplicate entry in the ${profile} tool list: ${resource}`);
      tools.add(resource);
    }
    if (tools.size === 0) throw new Error(`agent profiles cedar: the ${profile} profile grants nothing`);
    if (sets.has(profile)) throw new Error(`agent profiles cedar: a second permit for ${profile}`);
    sets.set(profile, tools);
  }
  if (sets.size === 0) throw new Error("agent profiles cedar: no profile permit");
  return sets;
}

/** The per-profile tool counts, in the set's own order (the table's count-only probe). */
export function profileSetCounts(sets: AgentProfileSets): Record<string, number> {
  return Object.fromEntries([...sets].map(([profile, tools]) => [profile, tools.size]));
}

/**
 * One grant per server, in the server's order of first appearance, the server's
 * tools in the set's order. The loader unions overlapping grants the same way,
 * so the rendered row resolves to exactly the set.
 */
export function grantsFromProfileSet(tools: Iterable<string>): Array<{ server: string; tools: string[] }> {
  const byServer = new Map<string, string[]>();
  for (const entry of tools) {
    const dot = entry.indexOf(".");
    const server = entry.slice(0, dot);
    const tool = entry.slice(dot + 1);
    const list = byServer.get(server);
    if (list) list.push(tool);
    else byServer.set(server, [tool]);
  }
  return [...byServer].map(([server, list]) => ({ server, tools: list }));
}

/** The profile file's fixed text: everything in the file that is not a grant. */
export interface AgentProfileRenderOptions {
  /** The deployment profile the agent rows sit in. */
  readonly profileName?: string;
  readonly profileVersion?: number;
  readonly description?: string;
}

/** The one description the generated file carries: it names its source and the rule for changing it. */
export const GENERATED_PROFILE_DESCRIPTION =
  `GENERATED from the Telos policy set ${PROFILE_SET_PATH} (${PROFILE_SET_SOURCE.repo}, ${PROFILE_SET_SOURCE.path}) by \`pnpm profiles:render --write\`; never edit by hand - edit the Cedar set and regenerate. ` +
  "The wf-0security console deployment: one row per agent kind, and an unknown agent gets nothing.";

/** The default row: consent asks the operator and the timeout that denies is the loader's default (the Telos rule stated once, docs/0sec-strix-port.md rule 4). */
export const GENERATED_APPROVAL = Object.freeze({ policy: "ask" as const, timeoutSeconds: DEFAULT_APPROVAL_TIMEOUT_SECONDS });

/**
 * Render the profile file from the set: the committed JSON is exactly this
 * output. Agents appear in the set's permit order; each row carries one grant per
 * server and the approval row that consumes the deny-on-timeout rule.
 */
export function renderAgentProfilesFile(sets: AgentProfileSets, options: AgentProfileRenderOptions = {}): string {
  const agents: Record<string, unknown> = {};
  for (const [profile, tools] of sets) {
    agents[profile] = { mcp: { grants: grantsFromProfileSet(tools) }, approval: { ...GENERATED_APPROVAL } };
  }
  const file = {
    apiVersion: 1,
    kind: "AgentProfiles",
    profiles: {
      [options.profileName ?? "console"]: {
        version: options.profileVersion ?? 1,
        description: options.description ?? GENERATED_PROFILE_DESCRIPTION,
        agents,
      },
    },
  };
  return `${JSON.stringify(file, null, 2)}\n`;
}
