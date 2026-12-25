import { existsSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { homeStateDir } from "@0/engine/shared";
import { McpHost, connectMcpServers, parseMcpConfig, sanitizedEnv, type McpServerConfig, type McpToolHost } from "@0/engine";
import { filterMcpServerConfigs, scopeMcpHost, type McpGrant } from "@0/engine";
import { parseAgentProfilesCedar, parseAgentProfilesJson, resolveAgentProfile, type AgentProfileRow, type AgentProfileSets } from "@0/engine";

function findZeroverse(start: string): string | undefined {
  let directory = resolve(start);
  for (;;) {
    for (const candidate of [join(directory, "packages", "0verse"), join(directory, "0verse")]) {
      if (existsSync(join(candidate, "src/zeroverse/mcp.py"))) return candidate;
    }
    const parent = dirname(directory); if (parent === directory) return undefined;
    directory = parent;
  }
}

export interface ConsoleAgentScope {
  readonly configs: McpServerConfig[];
  /** The agent's row, when a profile file is configured. */
  readonly row?: AgentProfileRow;
  readonly grants?: readonly McpGrant[];
  readonly agent: string;
  readonly profile?: string;
  /** The Telos policy set the profile file was checked against at load (its path), or `off` when the check was turned off. */
  readonly policySet?: string;
}

/** The `ZERO_AGENT_POLICY_SET` value that turns the policy-set check off: loud, logged, never a deployment setting. */
export const POLICY_SET_OFF = "none";
/** The pinned copy's path beside the profile file: the repository layout (`config/agent-profiles.v1.json`, `config/telos/agent_profiles.cedar`). */
export const POLICY_SET_BESIDE = "telos/agent_profiles.cedar";

/**
 * The Telos policy set the profile file is checked against at load (the set is
 * `webfold-ai/telos` `telos-policy/policies/cedar/agent_profiles.cedar`; this
 * repository pins a byte-identical copy and renders the profile file from it).
 * `ZERO_AGENT_POLICY_SET` names the copy; unset, the copy beside the profile
 * file is used; the literal `none` turns the check off with one warning line.
 * A set that cannot be read or parsed is a named error, never a silent trust of
 * the file: the console does not start on a profile it cannot check.
 */
export function consolePolicySets(file: string, env: NodeJS.ProcessEnv = process.env): { sets: AgentProfileSets | undefined; source: string } {
  const configured = env.ZERO_AGENT_POLICY_SET?.trim();
  if (configured === POLICY_SET_OFF) {
    console.warn(`[console] agent profiles: the Telos policy set check is OFF (ZERO_AGENT_POLICY_SET=${POLICY_SET_OFF}); the profile file is trusted as generated`);
    return { sets: undefined, source: "off" };
  }
  const path = configured || join(dirname(file), POLICY_SET_BESIDE);
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new Error(`ZERO_AGENT_PROFILES is set but the Telos policy set at ${path} cannot be read (${error instanceof Error ? error.message : String(error)}); set ZERO_AGENT_POLICY_SET to the Cedar set's path, or to "${POLICY_SET_OFF}" to trust the profile file as generated`);
  }
  try {
    return { sets: parseAgentProfilesCedar(text), source: path };
  } catch (error) {
    throw new Error(`the Telos policy set at ${path} does not parse: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/**
 * The MCP servers and tool grants for one agent. With `ZERO_AGENT_PROFILES` set,
 * exactly one profile must be named and the agent's row decides what it sees
 * (default deny: a missing row grants nothing), and the file is checked against
 * the Telos policy set at load (`consolePolicySets`): a row or a grant the set
 * does not carry is refused. Without it, the legacy global `ZERO_MCP` applies
 * unchanged, which is the documented rollback.
 */
export function consoleAgentScope(workspaceRoot: string, env: NodeJS.ProcessEnv = process.env): ConsoleAgentScope {
  const configs = consoleMcpConfig(workspaceRoot, env);
  const agent = env.ZERO_AGENT_NAME?.trim() || "console";
  const file = env.ZERO_AGENT_PROFILES?.trim();
  if (!file) return { configs, agent };
  const profile = env.ZERO_AGENT_PROFILE?.trim();
  if (!profile) throw new Error("ZERO_AGENT_PROFILES is set but ZERO_AGENT_PROFILE names no profile");
  const policy = consolePolicySets(file, env);
  const set = parseAgentProfilesJson(readFileSync(file, "utf8"), { knownServers: configs.map(config => config.id), policySets: policy.sets });
  const row = resolveAgentProfile(set, profile, agent);
  return { configs: filterMcpServerConfigs(configs, row.grants), row, grants: row.grants, agent, profile, policySet: policy.source };
}

/**
 * Scope a composed host (operator/service servers plus extension servers) to the
 * agent's profile row. The extension host is layered on top of the base host, so
 * this must run after both are composed: otherwise default deny would not cover
 * extension-declared servers.
 */
export function scopeConsoleHost<T extends McpToolHost>(host: T | undefined, workspaceRoot: string, env: NodeJS.ProcessEnv = process.env): T | McpToolHost | undefined {
  if (!host || !env.ZERO_AGENT_PROFILES?.trim()) return host;
  const scope = consoleAgentScope(workspaceRoot, env);
  return scopeMcpHost(host, scope.grants ?? [], `agent "${scope.agent}"`);
}

/** Each console connects these configs independently: engine caches never cross chats. */
export function consoleMcpConfig(workspaceRoot: string, env: NodeJS.ProcessEnv = process.env): McpServerConfig[] {
  // An explicit configuration (including [] or an empty string) is authoritative.
  if (env.ZERO_MCP !== undefined) return parseMcpConfig(env.ZERO_MCP);
  if (env.ZERO_0VERSE_MCP === "0") return [];
  const explicit = env.ZERO_0VERSE_ROOT;
  const root = explicit ? resolve(explicit) : findZeroverse(workspaceRoot) ?? findZeroverse(dirname(fileURLToPath(import.meta.url)));
  if (!root) return [];
  if (!existsSync(join(root, "src/zeroverse/mcp.py"))) throw new Error(`0verse MCP source not found at ${root}`);
  const runtimePath = env.ZERO_0VERSE_RUNTIME_CONFIG ?? join(homeStateDir(), "zeroverse-runtime.json");
  let runtime: Record<string, string> = {};
  if (existsSync(runtimePath)) {
    try {
      const value = JSON.parse(readFileSync(runtimePath, "utf8"));
      if (!value || value.version !== 1) throw new Error("Expected version 1");
      for (const key of ["pythonPath", "ghidraInstallDir", "javaHome"]) {
        if (value[key] !== undefined && (typeof value[key] !== "string" || !isAbsolute(value[key]) || !existsSync(value[key]))) throw new Error(`Invalid ${key}`);
      }
      runtime = value;
    } catch (error) { throw new Error(`Invalid 0verse runtime configuration ${runtimePath}: ${error instanceof Error ? error.message : String(error)}`); }
  }
  const python = runtime.pythonPath ?? join(root, ".venv/bin/python");
  if (!existsSync(python)) throw new Error(`0verse MCP requires its local environment at ${python}. Install 0verse dependencies or set ZERO_0VERSE_MCP=0 to disable it.`);
  const childEnv = sanitizedEnv(env);
  childEnv.PYTHONPATH = [join(root, "src"), env.PYTHONPATH].filter(Boolean).join(process.platform === "win32" ? ";" : ":");
  childEnv.PYTHONUNBUFFERED = "1";
  if (env.GHIDRA_INSTALL_DIR ?? runtime.ghidraInstallDir) childEnv.GHIDRA_INSTALL_DIR = (env.GHIDRA_INSTALL_DIR ?? runtime.ghidraInstallDir)!;
  if (env.JAVA_HOME ?? runtime.javaHome) childEnv.JAVA_HOME = (env.JAVA_HOME ?? runtime.javaHome)!;
  childEnv.ZEROVERSE_FLYWHEEL = env.ZEROVERSE_FLYWHEEL ?? "1";
  // Python's local path policy must follow this chat, not the installation tree.
  childEnv.ZEROVERSE_WORKSPACE_ROOT = resolve(workspaceRoot);
  return [{ id: "zeroverse", command: python, args: ["-m", "zeroverse.mcp"], cwd: resolve(workspaceRoot), env: childEnv }];
}

let skipLogged = false;
/** 0verse is optional: a missing or broken environment skips it with one log line and never stops a thread or the console. */
function skipZeroverse(error: unknown): void {
  if (skipLogged) return; skipLogged = true;
  console.warn(`[console] 0verse MCP skipped: ${error instanceof Error ? error.message : String(error)}`);
}

/** The optional 0verse engine is skipped (one log line) when its environment is missing; `ZERO_MCP` configuration errors still fail. */
export async function connectConsoleMcp(workspaceRoot: string, env: NodeJS.ProcessEnv = process.env): Promise<McpToolHost | undefined> {
  // A configured profile file is authoritative: only the agent's row is connected,
  // and the shared host is scoped to its grants (default deny).
  if (env.ZERO_AGENT_PROFILES?.trim()) {
    const scope = consoleAgentScope(workspaceRoot, env);
    // One line, no credential: which profile and row the console runs under, and what it grants.
    console.info(`[console] MCP profile "${scope.profile}" agent "${scope.agent}": ${scope.configs.length} server(s), ${scope.grants?.length ?? 0} grant(s), checked against the Telos policy set (${scope.policySet ?? "none"})`);
    const host = await connectMcpServers(scope.configs);
    return host ? scopeMcpHost(host, scope.grants ?? [], `agent "${scope.agent}"`) : undefined;
  }
  let configs: McpServerConfig[];
  try { configs = consoleMcpConfig(workspaceRoot, env); }
  catch (error) { if (env.ZERO_MCP !== undefined) throw error; skipZeroverse(error); return connectMcpServers([]); }
  if (env.ZERO_MCP !== undefined || configs.length === 0) return connectMcpServers(configs);
  const host = new McpHost();
  try {
    for (const config of configs) {
      if ("url" in config) await host.connectHttp(config); else await host.connectStdio(config);
    }
    const known = new Set(["get_capabilities", "list_bug_classes", "triage_binary", "preflight_binary", "scan_binary", "list_findings", "get_pov", "get_report", "recall_similar"]);
    for (const tool of host.registeredTools()) {
      const name = tool.name.replace(/^mcp__zeroverse__/, "");
      if (!known.has(name)) continue;
      host.setToolGateFlags(tool.name, { networkCapable: name === "scan_binary", readOnly: name !== "scan_binary" });
    }
    return host;
  } catch (error) {
    await host.closeAll();
    skipZeroverse(error); return connectMcpServers([]);
  }
}
