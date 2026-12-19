/** Pure parsers and resolvers for GitHub CLI output, config and token slots. Nothing here runs a process or reads a token. */

export const GITHUB_DEVICE_URL = "https://github.com/login/device";
/** Scopes pull requests and repository listing need on a classic/OAuth login. */
export const REQUIRED_GITHUB_SCOPES: readonly string[] = ["repo"];
export const GITHUB_SCOPE_REFRESH_HINT = "gh auth refresh -s repo";
export const GITHUB_SIGN_IN_SCOPES = "repo,read:org";

export type GithubTokenSource = "cli" | "environment";
/** Why a probe did not produce a login; null means it did. */
export type GithubStatusReason = "malformed" | "no-host" | "logged-out" | "command" | null;
export interface GithubAuthStatus { connected: boolean; account: string | null; scopes: string[]; source: GithubTokenSource | null; reason: GithubStatusReason }

export interface GhVersion { major: number; minor: number; patch: number }
/** `gh auth status --json hosts` exists from 2.67; older builds reject the flag with `unknown flag: --json`. */
export const GH_AUTH_STATUS_JSON_VERSION: GhVersion = { major: 2, minor: 67, patch: 0 };
/** The caretaker-managed token slot, relative to the console data root (HOME in the deployed container). */
export const GITHUB_TOKEN_SLOT_PATH = "slots/github-token";
export type GhConfigSource = "GH_CONFIG_DIR" | "HOME" | "XDG_CONFIG_HOME" | "none";
export interface GhConfigResolution { dir: string | null; source: GhConfigSource }
export interface GithubTokenSlot { path: string; source: "environment" | "default" }

const codePattern = /(?:one-time|device|verification) code[^A-Z0-9]*([A-Z0-9]{4}-[A-Z0-9]{4})\b/i;

/** Extracts the one-time code from `gh auth login --web` output. The URL is always GitHub's fixed device page, never taken from output. */
export function parseDeviceCode(output: string): { userCode: string; verificationUrl: string } | null {
  const code = codePattern.exec(output.slice(-8_000))?.[1];
  return code ? { userCode: code.toUpperCase(), verificationUrl: GITHUB_DEVICE_URL } : null;
}

export function splitScopes(value: unknown): string[] {
  const list = Array.isArray(value) ? value : typeof value === "string" ? value.split(/[,\s]+/) : [];
  return [...new Set(list.filter((item): item is string => typeof item === "string").map(item => item.trim().replace(/^['"]|['"]$/g, "")).filter(Boolean))].slice(0, 50);
}

const noStatus = (reason: GithubStatusReason): GithubAuthStatus => ({ connected: false, account: null, scopes: [], source: null, reason });
const validLogin = (value: unknown): string | null => typeof value === "string" && /^[A-Za-z0-9-]{1,39}$/.test(value) ? value : null;

/** `gh version 2.46.0 (2024-03-06)` -> { major: 2, minor: 46, patch: 0 }. */
export function parseGhVersion(output: string): GhVersion | null {
  const match = /\bgh version (\d+)\.(\d+)\.(\d+)\b/.exec(output);
  return match ? { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) } : null;
}

/** True when the installed gh understands `auth status --json hosts`. */
export function supportsAuthStatusJson(version: GhVersion | null): boolean {
  if (!version) return false;
  const floor = GH_AUTH_STATUS_JSON_VERSION;
  if (version.major !== floor.major) return version.major > floor.major;
  if (version.minor !== floor.minor) return version.minor > floor.minor;
  return version.patch >= floor.patch;
}

/**
 * Where gh keeps hosts.yml. Explicit GH_CONFIG_DIR wins, then the ordinary HOME location, then XDG.
 * The console runs with HOME=/data, but an exec shell can inherit HOME=/root, so callers pass the
 * resolved directory to gh instead of trusting whatever it inherited.
 */
export function resolveGhConfigDir(env: NodeJS.ProcessEnv): GhConfigResolution {
  const clean = (value: string | undefined): string | null => value && value.trim() ? value.trim() : null;
  const explicit = clean(env["GH_CONFIG_DIR"]);
  if (explicit) return { dir: explicit, source: "GH_CONFIG_DIR" };
  const home = clean(env["HOME"]);
  if (home) return { dir: `${home.replace(/\/+$/, "")}/.config/gh`, source: "HOME" };
  const xdg = clean(env["XDG_CONFIG_HOME"]);
  if (xdg) return { dir: `${xdg.replace(/\/+$/, "")}/gh`, source: "XDG_CONFIG_HOME" };
  return { dir: null, source: "none" };
}

/**
 * The token slot to try: GH_TOKEN_FILE when configured, otherwise the slot under the data root only if it
 * exists. `exists` is injected so the choice is testable without touching the real filesystem. Whether the
 * file can actually be read is decided by the caller at use time.
 */
export function resolveGithubTokenSlot(env: NodeJS.ProcessEnv, exists: (path: string) => boolean): GithubTokenSlot | null {
  const configured = typeof env["GH_TOKEN_FILE"] === "string" && env["GH_TOKEN_FILE"].trim() ? env["GH_TOKEN_FILE"].trim() : null;
  if (configured) return { path: configured, source: "environment" };
  const home = typeof env["HOME"] === "string" && env["HOME"].trim() ? env["HOME"].trim().replace(/\/+$/, "") : null;
  if (!home) return null;
  const fallback = `${home}/${GITHUB_TOKEN_SLOT_PATH}`;
  return exists(fallback) ? { path: fallback, source: "default" } : null;
}

/** Reads `gh auth status --json hosts` (gh >= 2.67) defensively, keeping why it failed. */
export function parseAuthStatus(stdout: string): GithubAuthStatus {
  let parsed: unknown;
  try { parsed = JSON.parse(stdout); } catch { return noStatus("malformed"); }
  const hosts = parsed && typeof parsed === "object" && "hosts" in parsed ? parsed.hosts : null;
  if (!hosts || typeof hosts !== "object") return noStatus("malformed");
  if (!("github.com" in hosts)) return noStatus(Object.keys(hosts).length ? "no-host" : "logged-out");
  const accounts = hosts["github.com"];
  if (!Array.isArray(accounts)) return noStatus("malformed");
  if (accounts.length === 0) return noStatus("logged-out");
  const entry = accounts.find((item: unknown) => item && typeof item === "object" && "active" in item && item.active === true);
  if (!entry || typeof entry !== "object") return noStatus("logged-out");
  const record = entry as Record<string, unknown>;
  const login = validLogin(record["login"]);
  const tokenSource = typeof record["tokenSource"] === "string" ? record["tokenSource"] : "";
  const connected = record["state"] === "success" && login !== null;
  return {
    connected,
    account: login,
    scopes: splitScopes(record["scopes"]),
    source: connected ? (/^(?:GH|GITHUB)_[A-Z_]*TOKEN$/.test(tokenSource) ? "environment" : "cli") : null,
    reason: connected ? null : record["state"] === "success" ? "malformed" : "logged-out",
  };
}

/**
 * Reads the classic `gh auth status` text that every version prints, including 2.46. Only the
 * github.com section is considered; the token itself is never captured or returned.
 */
export function parseAuthStatusText(output: string): GithubAuthStatus {
  const lines = output.split(/\r?\n/);
  const hostLine = /^([A-Za-z0-9.-]+\.[A-Za-z]{2,})$/;
  const loginLine = /Logged in to (\S+) (?:account|as) ([A-Za-z0-9-]{1,39})\b/;
  const failedLine = /Failed to log in to (\S+)/;
  const scopesLine = /Token scopes:\s*(.+)$/;
  let githubHostSeen = false;
  let loggedOut = false;
  let failed = false;
  let current: { login: string; scopes: string[]; source: GithubTokenSource } | null = null;
  let githubLogin: { login: string; scopes: string[]; source: GithubTokenSource } | null = null;
  for (const raw of lines) {
    const line = raw.trim();
    const host = hostLine.exec(line)?.[1];
    if (host) { if (host === "github.com") githubHostSeen = true; current = null; continue; }
    if (/not logged (?:in|into)/i.test(line)) { loggedOut = true; continue; }
    if (failedLine.test(line)) { failed = true; continue; }
    const login = loginLine.exec(line);
    if (login) {
      if (login[1] !== "github.com") continue;
      githubHostSeen = true;
      current = { login: login[2], scopes: [], source: /\((?:GH_TOKEN|GITHUB_TOKEN)\)/i.test(line) ? "environment" : "cli" };
      if (!githubLogin) githubLogin = current;
      continue;
    }
    const scopes = scopesLine.exec(line);
    if (scopes && current) current.scopes = splitScopes(scopes[1]);
  }
  if (githubLogin) return { connected: true, account: githubLogin.login, scopes: githubLogin.scopes, source: githubLogin.source, reason: null };
  if (loggedOut || failed) return noStatus("logged-out");
  return noStatus(githubHostSeen ? "malformed" : "no-host");
}

/**
 * Scopes a classic or OAuth login lacks. Fine-grained tokens report no scopes at all, so an empty list
 * is "unknown" and never reported as missing.
 */
export function missingScopes(scopes: readonly string[]): string[] {
  if (scopes.length === 0) return [];
  return REQUIRED_GITHUB_SCOPES.filter(required => !scopes.includes(required));
}

/** `github-authentication-token-expiration: 2026-12-01 00:00:00 UTC` from `gh api --include` output. */
export function parseTokenExpiry(headers: string): string | null {
  const value = /^github-authentication-token-expiration:\s*(.+?)\s*$/im.exec(headers)?.[1];
  if (!value) return null;
  const time = Date.parse(value.replace(/ UTC$/, "Z").replace(" ", "T"));
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}

/** Maps `gh auth login --with-token` stderr to a user-safe failure. Never echoes the raw text. */
export function classifyLoginFailure(stderr: string): "rejected" | "storage" | "unknown" {
  if (/keyring|keychain|write|permission denied|read-only/i.test(stderr)) return "storage";
  if (/401|bad credentials|invalid|authentication failed|not accept|scope|token/i.test(stderr)) return "rejected";
  return "unknown";
}

/** Environment for a sign-in child process: a fixed allowlist, so ambient GH_TOKEN/GITHUB_TOKEN or proxies with credentials never reach it. */
export function scrubbedGhEnv(source: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const allowed = /^(?:PATH|HOME|USER|LOGNAME|SHELL|LANG|LC_[A-Z]+|TMPDIR|TERM|XDG_[A-Z_]+|SSL_CERT_FILE|SSL_CERT_DIR|SYSTEMROOT|APPDATA|LOCALAPPDATA|USERPROFILE|GH_CONFIG_DIR)$/;
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(source)) if (value !== undefined && allowed.test(key)) env[key] = value;
  env["BROWSER"] = "true"; env["GH_BROWSER"] = "true"; env["NO_COLOR"] = "1";
  return env;
}
