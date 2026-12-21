/**
 * Per-agent MCP scoping: a least-privilege view over one shared MCP host.
 *
 * The console connects MCP servers once per session (`console-mcp.ts`), so the
 * host is shared by every agent that runs in that session. A grant list is the
 * only thing an agent is allowed to see:
 *
 *   { server: "operately" }                       every tool of the server
 *   { server: "netbird", tools: ["list_peers"] }   one named tool
 *
 * Default deny: an empty grant list exposes no tool, and every call is refused
 * with a named error instead of reaching the transport. Parsing is strict (an
 * unknown field, a duplicate server or an empty tool list is refused), because
 * a typo in a security policy must fail loudly, never widen it.
 */

import { isSafeMcpServerId, parseMcpToolName } from "./mcp-adapt.js";
import type { McpLazyView, McpOperatorChannel, McpServerConfig, McpToolGateFlags, McpToolHost } from "./mcp-host.js";
import type { ToolDefinition, ToolResult } from "./types.js";

/** One MCP server an agent may use, optionally limited to named tools. */
export interface McpGrant {
  readonly server: string;
  readonly tools?: readonly string[];
}

const GRANT_FIELDS = new Set(["server", "tools"]);

/** Strict parse of a grant list (a profile field, never model or guest input). */
export function parseMcpGrants(value: unknown, where = "MCP grants"): McpGrant[] {
  if (!Array.isArray(value)) throw new Error(`${where}: expected an array of {server, tools?}`);
  const seen = new Set<string>();
  const out: McpGrant[] = [];
  for (const [index, item] of value.entries()) {
    if (!item || typeof item !== "object" || Array.isArray(item)) throw new Error(`${where}[${index}]: expected an object {server, tools?}`);
    const record = item as Record<string, unknown>;
    for (const key of Object.keys(record)) if (!GRANT_FIELDS.has(key)) throw new Error(`${where}[${index}]: unknown field "${key}"`);
    const server = record.server;
    if (!isSafeMcpServerId(server)) throw new Error(`${where}[${index}]: "server" must be a safe MCP server id`);
    if (seen.has(server)) throw new Error(`${where}[${index}]: duplicate server "${server}"`);
    seen.add(server);
    const tools = record.tools;
    if (tools !== undefined) {
      if (!Array.isArray(tools) || tools.length === 0 || tools.some(tool => typeof tool !== "string" || tool.length === 0)) {
        throw new Error(`${where}[${index}]: "tools" must be a non-empty array of tool names`);
      }
      if (new Set(tools).size !== tools.length) throw new Error(`${where}[${index}]: duplicate tool in "tools"`);
    }
    out.push({ server, ...(tools ? { tools: [...(tools as string[])] } : {}) });
  }
  return out;
}

/** The grant for a server id, if the agent has one. */
export function grantForServer(grants: readonly McpGrant[], server: string): McpGrant | undefined {
  return grants.find(grant => grant.server === server);
}

/** True when the agent may use this namespaced `mcp__<server>__<tool>` name. */
export function grantAllowsTool(grants: readonly McpGrant[], toolName: string): boolean {
  const parsed = parseMcpToolName(toolName);
  if (!parsed) return false;
  const grant = grantForServer(grants, parsed.server);
  if (!grant) return false;
  return grant.tools === undefined || grant.tools.includes(parsed.tool);
}

/** True when the agent may use the server at all (for a lazy index entry or a server start). */
export function grantAllowsServer(grants: readonly McpGrant[], server: string): boolean {
  return grantForServer(grants, server) !== undefined;
}

/**
 * Keep only the server configs an agent is granted, preserving order. A server
 * the agent has no grant for is never started, so its credential never enters
 * that agent's process.
 */
export function filterMcpServerConfigs(configs: readonly McpServerConfig[], grants: readonly McpGrant[]): McpServerConfig[] {
  return configs.filter(config => grantAllowsServer(grants, config.id));
}

/**
 * Wrap a host so it exposes exactly the granted tools. Everything else (the
 * operator channel, lazy loading, teardown) is delegated to the same host, so
 * the wrapper adds a restriction and no capability.
 */
export function scopeMcpHost(base: McpToolHost, grants: readonly McpGrant[], label = "this agent"): McpToolHost {
  const refused = (name: string): ToolResult => {
    const parsed = parseMcpToolName(name);
    const server = parsed?.server ?? name;
    return { success: false, output: null, error: `MCP server "${server}" is not granted to ${label}` };
  };
  const scoped: McpToolHost = {
    registeredTools: (): ToolDefinition[] => base.registeredTools().filter(def => grantAllowsTool(grants, def.name)),
    toolGateFlags: (name: string): McpToolGateFlags | undefined => grantAllowsTool(grants, name) ? base.toolGateFlags?.(name) : undefined,
    callTool: (name, args, options) => grantAllowsTool(grants, name) ? base.callTool(name, args, options) : Promise.resolve(refused(name)),
    closeAll: () => base.closeAll(),
  };
  if (base.lazyServers) {
    scoped.lazyServers = (): McpLazyView => {
      const view = base.lazyServers!();
      return { index: view.index.filter(def => grantAllowsServer(grants, def.name.replace(/^mcp__/, ""))), loaded: new Set([...view.loaded].filter(name => grantAllowsTool(grants, name))) };
    };
  }
  if (base.loadServer) {
    scoped.loadServer = async (indexName: string) => {
      const server = indexName.replace(/^mcp__/, "");
      if (!grantAllowsServer(grants, server)) return { ok: false, message: `MCP server "${server}" is not granted to ${label}` };
      return base.loadServer!(indexName);
    };
  }
  if (base.attachOperator) scoped.attachOperator = (channel: McpOperatorChannel) => base.attachOperator!(channel);
  return scoped;
}
