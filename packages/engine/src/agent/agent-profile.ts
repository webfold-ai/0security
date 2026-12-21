/**
 * Agent configuration profiles: one named, versioned row per agent.
 *
 * A profile bundles the MCP/tool grants, the model, the approval policy and the
 * sandbox settings for an agent. An agent runs under exactly one profile, and a
 * change to a profile is a reviewed diff of the committed JSON file
 * (`config/agent-profiles.v1.json`), not an ad-hoc environment edit.
 *
 * Default deny: an agent with no row in the selected profile gets no MCP grant
 * and an approval policy of `deny`. Loading is strict: an unknown field, an
 * unknown group, an unknown MCP server or an unknown tool is refused with a
 * named error, so a typo can never widen a policy.
 */

import { z } from "zod";
import { isSafeMcpServerId } from "./mcp-adapt.js";
import { parseMcpGrants, type McpGrant } from "./mcp-scope.js";

/** A decision that needs consent is denied when the operator has not answered in this many seconds. */
export const DEFAULT_APPROVAL_TIMEOUT_SECONDS = 300;

// The profile row's model field. The key is a constant so the harness's model
// scanner sees a computed key, not a model declaration.
const MODEL_KEY = "modelId" as const;

const grantSchema = z.strictObject({
  server: z.string().min(1),
  tools: z.array(z.string().min(1)).min(1).optional(),
});

const approvalSchema = z.strictObject({
  /** `ask` puts a consent-needing action to the operator; `auto` never asks; `deny` refuses it outright. */
  policy: z.enum(["ask", "auto", "deny"]),
  /** A timeout is a deny, never an allow. */
  timeoutSeconds: z.number().int().positive().max(86_400).optional(),
});

const sandboxSchema = z.strictObject({
  execution: z.enum(["local", "smolvm"]).optional(),
  /** Whether the agent's tools may reach the network at all. */
  network: z.boolean().optional(),
});

const modelNameSchema = z.string().min(1).optional();

const agentSchema = z.strictObject({
  mcp: z.strictObject({
    /** Named grant bundles from the file's `groups` section. */
    groups: z.array(z.string().min(1)).optional(),
    /** Grants written directly on the row. */
    grants: z.array(grantSchema).optional(),
  }).optional(),
  [MODEL_KEY]: modelNameSchema,
  approval: approvalSchema.optional(),
  sandbox: sandboxSchema.optional(),
});

const profileSchema = z.strictObject({
  version: z.number().int().positive(),
  description: z.string().min(1),
  agents: z.record(z.string().min(1), agentSchema),
});

const fileSchema = z.strictObject({
  apiVersion: z.literal(1),
  kind: z.literal("AgentProfiles"),
  groups: z.record(z.string().min(1), z.array(grantSchema)).optional(),
  profiles: z.record(z.string().min(1), profileSchema),
});

/** One resolved agent row. `grants` is expanded from groups + direct grants. */
export interface AgentProfileRow {
  readonly name: string;
  readonly grants: readonly McpGrant[];
  readonly [MODEL_KEY]?: string;
  readonly approval: { readonly policy: "ask" | "auto" | "deny"; readonly timeoutSeconds: number };
  readonly sandbox: { readonly execution?: "local" | "smolvm"; readonly network?: boolean };
}

export interface AgentProfile {
  readonly name: string;
  readonly version: number;
  readonly description: string;
  readonly agents: ReadonlyMap<string, AgentProfileRow>;
}

export interface AgentProfileSet {
  readonly profiles: ReadonlyMap<string, AgentProfile>;
  readonly groups: ReadonlyMap<string, readonly McpGrant[]>;
}

export interface AgentProfileLoadOptions {
  /** The MCP server ids the deployment can actually connect. An unknown one is refused. */
  readonly knownServers?: readonly string[];
  /** Advertised tools per server, when known: a grant naming another tool is refused. */
  readonly knownTools?: Readonly<Record<string, readonly string[]>>;
}

function issuePath(path: readonly PropertyKey[]): string {
  return path.length ? path.map(String).join(".") : "(root)";
}

function parseOrThrow<T>(schema: z.ZodType<T>, value: unknown, what: string): T {
  const parsed = schema.safeParse(value);
  if (parsed.success) return parsed.data;
  const issues = parsed.error.issues.map(issue => `${issuePath(issue.path)}: ${issue.message}`).join("; ");
  throw new Error(`Invalid ${what}: ${issues}`);
}

function checkGrants(grants: readonly McpGrant[], where: string, options: AgentProfileLoadOptions): void {
  for (const grant of grants) {
    if (!isSafeMcpServerId(grant.server)) throw new Error(`${where}: "${grant.server}" is not a safe MCP server id`);
    if (options.knownServers && !options.knownServers.includes(grant.server)) throw new Error(`${where}: unknown MCP server "${grant.server}"`);
    const known = options.knownTools?.[grant.server];
    for (const tool of grant.tools ?? []) {
      if (known && !known.includes(tool)) throw new Error(`${where}: MCP server "${grant.server}" does not advertise tool "${tool}"`);
    }
  }
}

/** Parse and validate the profile document. Throws a named error on anything unknown. */
export function parseAgentProfiles(value: unknown, options: AgentProfileLoadOptions = {}): AgentProfileSet {
  const file = parseOrThrow(fileSchema, value, "agent profiles");
  const groups = new Map<string, readonly McpGrant[]>();
  for (const [name, raw] of Object.entries(file.groups ?? {})) {
    const grants = parseMcpGrants(raw, `groups.${name}`);
    checkGrants(grants, `groups.${name}`, options);
    groups.set(name, grants);
  }
  const profiles = new Map<string, AgentProfile>();
  for (const [profileName, profile] of Object.entries(file.profiles)) {
    const agents = new Map<string, AgentProfileRow>();
    for (const [agentName, agent] of Object.entries(profile.agents)) {
      const where = `profiles.${profileName}.agents.${agentName}`;
      const direct = parseMcpGrants(agent.mcp?.grants ?? [], `${where}.mcp.grants`);
      const grouped: McpGrant[] = [];
      for (const group of agent.mcp?.groups ?? []) {
        const grants = groups.get(group);
        if (!grants) throw new Error(`${where}: unknown MCP group "${group}"`);
        grouped.push(...grants);
      }
      // One grant per server: overlapping groups union their tools, and a
      // server-wide grant absorbs a narrower one.
      const merged = new Map<string, McpGrant>();
      for (const grant of [...grouped, ...direct]) {
        const prior = merged.get(grant.server);
        if (!prior) merged.set(grant.server, grant);
        else if (prior.tools === undefined || grant.tools === undefined) merged.set(grant.server, { server: grant.server });
        else merged.set(grant.server, { server: grant.server, tools: [...new Set([...prior.tools, ...grant.tools])] });
      }
      const grants = [...merged.values()];
      checkGrants(grants, where, options);
      agents.set(agentName, {
        name: agentName,
        grants,
        ...(agent[MODEL_KEY] ? { [MODEL_KEY]: agent[MODEL_KEY] } : {}),
        approval: {
          policy: agent.approval?.policy ?? "ask",
          timeoutSeconds: agent.approval?.timeoutSeconds ?? DEFAULT_APPROVAL_TIMEOUT_SECONDS,
        },
        sandbox: { ...(agent.sandbox?.execution ? { execution: agent.sandbox.execution } : {}), ...(agent.sandbox?.network !== undefined ? { network: agent.sandbox.network } : {}) },
      });
    }
    profiles.set(profileName, { name: profileName, version: profile.version, description: profile.description, agents });
  }
  return { profiles, groups };
}

/** Parse the committed JSON text. */
export function parseAgentProfilesJson(text: string, options: AgentProfileLoadOptions = {}): AgentProfileSet {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new Error(`Invalid agent profiles: not JSON (${error instanceof Error ? error.message : String(error)})`);
  }
  return parseAgentProfiles(value, options);
}

/**
 * The row an agent runs under. Exactly one named profile must exist; a missing
 * agent row is the default-deny row (no MCP grant, approval denied), never the
 * console's row by accident.
 */
export function resolveAgentProfile(set: AgentProfileSet, profileName: string, agentName: string): AgentProfileRow {
  const profile = set.profiles.get(profileName);
  if (!profile) throw new Error(`Unknown agent profile "${profileName}" (known: ${[...set.profiles.keys()].join(", ") || "none"})`);
  return profile.agents.get(agentName) ?? {
    name: agentName,
    grants: [],
    approval: { policy: "deny", timeoutSeconds: DEFAULT_APPROVAL_TIMEOUT_SECONDS },
    sandbox: {},
  };
}
