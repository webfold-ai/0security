import { execFile, spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { accessSync, constants, readFileSync } from "node:fs";
import { hostname } from "node:os";
import { promisify } from "node:util";
import { ConsoleGatewayError } from "./console-gateway.js";
import { audit } from "./audit.js";
import {
  GITHUB_SCOPE_REFRESH_HINT, GITHUB_SIGN_IN_SCOPES, classifyLoginFailure, missingScopes, parseAuthStatus, parseAuthStatusText, parseDeviceCode, parseGhVersion, parseTokenExpiry,
  resolveGhConfigDir, resolveGithubTokenSlot, scrubbedGhEnv, supportsAuthStatusJson,
  type GithubAuthStatus, type GithubTokenSource,
} from "./github-gh-output.js";

const execute = promisify(execFile);
export const GITHUB_SIGN_IN_TIMEOUT_MS = 5 * 60_000;
const EXPIRY_CACHE_MS = 5 * 60_000;

interface GhRun { code: number | null; stdout: string; stderr: string }

/** Runs gh without throwing: a logged-out `auth status` exits non-zero and is still useful output. */
function runGh(args: string[], env: NodeJS.ProcessEnv, timeoutMs: number): Promise<GhRun> {
  return new Promise(resolve => {
    let settled = false;
    let timer: NodeJS.Timeout | null = null;
    const done = (result: GhRun): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(result);
    };
    const child = spawn("gh", args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    timer = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
    timer.unref();
    child.stdout?.on("data", (chunk: Buffer) => { stdout = `${stdout}${chunk.toString("utf8")}`.slice(-1_000_000); });
    child.stderr?.on("data", (chunk: Buffer) => { stderr = `${stderr}${chunk.toString("utf8")}`.slice(-64_000); });
    child.once("error", () => { done({ code: null, stdout, stderr }); });
    child.once("exit", code => { done({ code, stdout, stderr }); });
  });
}

export type GithubPhase = "idle" | "running" | "connected" | "failed" | "cancelled" | "timeout" | "unavailable";
export type GithubAuthMode = "login" | "refresh";
interface DeviceAuth { phase: GithubPhase; message: string; verificationUrl?: string; userCode?: string }
export interface GithubAccount {
  available: boolean;
  connected: boolean;
  account: string | null;
  scopes: string[];
  /** Scopes pull requests need that this login lacks (classic/OAuth logins only). */
  missingScopes: string[];
  refreshCommand: string | null;
  /** Where the login lives: the GitHub CLI's own store, or a GH_TOKEN/GITHUB_TOKEN environment variable. */
  source: GithubTokenSource | null;
  expiresAt: string | null;
  /** The computer the sign-in runs on. */
  computer: string;
  deviceAuth: DeviceAuth;
}
/** Validates the optional `{ mode }` body of POST github/device-auth. */
export function parseAuthMode(input: unknown): GithubAuthMode {
  const mode = input && typeof input === "object" && "mode" in input ? input.mode : undefined;
  if (mode === undefined || mode === "login") return "login";
  if (mode === "refresh") return "refresh";
  throw new ConsoleGatewayError("Unknown sign-in mode.", 400);
}
export interface GitHubAuthOptions { timeoutMs?: number; computer?: string }

/**
 * All GitHub access goes through the GitHub CLI's own login. The only token this class touches is a
 * caretaker-managed slot file: it is read at use time, handed straight to a gh child process, and never
 * stored, logged or returned. Every other credential is resolved by `gh` itself.
 */
export class GitHubPublicationAuth {
  #child: ChildProcess | null = null;
  #timer: NodeJS.Timeout | null = null;
  #state: DeviceAuth = { phase: "idle", message: "" };
  #expiry: { account: string; at: number; value: string | null } | null = null;
  readonly #warned = new Set<string>();
  readonly #timeoutMs: number;
  readonly #computer: string;
  constructor(options: GitHubAuthOptions = {}) { this.#timeoutMs = options.timeoutMs ?? GITHUB_SIGN_IN_TIMEOUT_MS; this.#computer = options.computer ?? hostname(); }

  #empty(partial: Partial<GithubAccount> & { deviceAuth: DeviceAuth }): GithubAccount {
    return { available: true, connected: false, account: null, scopes: [], missingScopes: [], refreshCommand: null, source: null, expiresAt: null, computer: this.#computer, ...partial };
  }

  #warnOnce(key: string, message: string): void {
    if (this.#warned.has(key)) return;
    this.#warned.add(key);
    console.warn(message);
  }

  /** Reads the token slot now, never caching its value. Returns null when absent, unreadable or malformed. */
  #tokenSlot(): string | null {
    const slot = resolveGithubTokenSlot(process.env, path => {
      try { accessSync(path, constants.R_OK); return true; } catch { return false; }
    });
    if (!slot) return null;
    let content: string;
    try { content = readFileSync(slot.path, "utf8"); }
    catch { this.#warnOnce(`unreadable:${slot.path}`, `[github-auth] token slot ${slot.path} is not readable; falling back to the GitHub CLI login.`); return null; }
    const token = content.trim();
    if (!token || /\s/.test(token)) { this.#warnOnce(`malformed:${slot.path}`, `[github-auth] token slot ${slot.path} is empty or malformed; falling back to the GitHub CLI login.`); return null; }
    return token;
  }

  /** Child environment with an explicit gh config directory, and optionally the token slot at use time. */
  #ghEnv(withTokenSlot: boolean): { env: NodeJS.ProcessEnv; tokenSlot: boolean } {
    const env: NodeJS.ProcessEnv = { ...process.env };
    const config = resolveGhConfigDir(process.env);
    if (config.dir) env["GH_CONFIG_DIR"] = config.dir;
    let tokenSlot = false;
    if (withTokenSlot) {
      const token = this.#tokenSlot();
      if (token) { env["GH_TOKEN"] = token; tokenSlot = true; }
    }
    return { env, tokenSlot };
  }

  async #probeText(env: NodeJS.ProcessEnv): Promise<GithubAuthStatus> {
    const result = await runGh(["auth", "status", "--hostname", "github.com"], env, 10_000);
    const output = `${result.stdout}\n${result.stderr}`;
    const parsed = parseAuthStatusText(output);
    // gh prints nothing when it cannot even start; that is a command failure, not "no host configured".
    return !parsed.connected && result.code !== 0 && parsed.reason === "no-host" && !output.trim() ? { ...parsed, reason: "command" } : parsed;
  }

  async status(): Promise<GithubAccount> {
    const versionRun = await runGh(["--version"], process.env, 5_000);
    if (versionRun.code !== 0) return this.#empty({ available: false, deviceAuth: { phase: "unavailable", message: "GitHub CLI is not installed on this computer." } });
    const version = parseGhVersion(versionRun.stdout);
    const { env, tokenSlot } = this.#ghEnv(true);
    let parsed: GithubAuthStatus;
    if (supportsAuthStatusJson(version)) {
      const result = await runGh(["auth", "status", "--hostname", "github.com", "--json", "hosts"], env, 10_000);
      parsed = parseAuthStatus(result.stdout);
      if (!parsed.connected && parsed.reason === "malformed" && /unknown (?:flag|option)/i.test(result.stderr)) parsed = await this.#probeText(env);
      else if (!parsed.connected && result.code !== 0 && parsed.reason === "no-host" && !result.stdout.trim()) parsed = { ...parsed, reason: "command" };
    } else {
      parsed = await this.#probeText(env);
    }
    if (parsed.reason === "malformed" || parsed.reason === "no-host" || parsed.reason === "command") {
      this.#warnOnce(`status:${parsed.reason}`, `[github-auth] gh auth status could not be read (${parsed.reason}); reporting not connected.`);
    }
    const missing = parsed.connected ? missingScopes(parsed.scopes) : [];
    const expiresAt = parsed.connected && parsed.account ? await this.#expiryFor(parsed.account, env) : null;
    return this.#empty({
      connected: parsed.connected, account: parsed.account, scopes: parsed.scopes, missingScopes: missing, refreshCommand: missing.length ? GITHUB_SCOPE_REFRESH_HINT : null,
      source: tokenSlot && parsed.connected ? "environment" : parsed.source, expiresAt,
      deviceAuth: parsed.connected && this.#state.phase !== "running" ? { phase: "connected", message: "" } : { ...this.#state },
    });
  }

  async #expiryFor(account: string, env: NodeJS.ProcessEnv): Promise<string | null> {
    const cached = this.#expiry;
    if (cached && cached.account === account && Date.now() - cached.at < EXPIRY_CACHE_MS) return cached.value;
    let value: string | null = null;
    try {
      const { stdout } = await execute("gh", ["api", "--include", "--hostname", "github.com", "user"], { timeout: 10_000, maxBuffer: 1_000_000, env });
      value = parseTokenExpiry(stdout.slice(0, stdout.indexOf("\n\n") >= 0 ? stdout.indexOf("\n\n") : undefined));
    } catch { /* Expiry is informational. */ }
    this.#expiry = { account, at: Date.now(), value };
    return value;
  }

  /** Validates a pasted token with the GitHub CLI before saving it in the CLI's own store. */
  async connect(value: unknown): Promise<GithubAccount> {
    if (this.#child) throw new ConsoleGatewayError("GitHub sign-in is already in progress.", 409);
    if (!value || typeof value !== "object" || !("token" in value) || typeof value.token !== "string" || !value.token.trim() || value.token.length > 16_000 || /\s/.test(value.token.trim())) throw new ConsoleGatewayError("Enter a GitHub token.", 400);
    const token = value.token.trim();
    const { promise, resolve, reject } = Promise.withResolvers<void>();
    const child = spawn("gh", ["auth", "login", "--hostname", "github.com", "--git-protocol", "https", "--with-token"], { env: scrubbedGhEnv(this.#ghEnv(false).env), stdio: ["pipe", "ignore", "pipe"] });
    this.#child = child;
    let stderr = "";
    child.stderr?.on("data", (chunk: Buffer) => { stderr = `${stderr}${chunk.toString("utf8")}`.slice(-4_000); });
    this.#state = { phase: "running", message: "Checking the token." };
    child.once("error", () => { reject(new ConsoleGatewayError("GitHub could not be started on this computer.", 500)); });
    child.once("exit", code => {
      if (code === 0) { resolve(); return; }
      const failure = classifyLoginFailure(stderr);
      reject(failure === "rejected" ? new ConsoleGatewayError("GitHub did not accept this token.", 422) : new ConsoleGatewayError("The token could not be saved on this computer.", 500));
    });
    child.stdin?.on("error", () => { /* Early exit closes the pipe. */ });
    child.stdin?.end(`${token}\n`);
    try { await promise; this.#state = { phase: "connected", message: "" }; this.#expiry = null; }
    catch (error) { this.#state = { phase: "failed", message: error instanceof Error ? error.message : "GitHub sign-in failed." }; throw error; }
    finally { if (this.#child === child) this.#child = null; }
    return this.status();
  }

  /** Single-flight `gh auth login --web` (or `gh auth refresh` to add missing scopes). Killed on cancel and after five minutes. */
  async start(mode: GithubAuthMode = "login"): Promise<GithubAccount> {
    if (this.#child) return this.status();
    const current = await this.status();
    if (!current.available) return current;
    this.#state = { phase: "running", message: "Requesting a code from GitHub." };
    const args = mode === "refresh"
      ? ["auth", "refresh", "--hostname", "github.com", "--scopes", "repo"]
      : ["auth", "login", "--hostname", "github.com", "--git-protocol", "https", "--web", "--scopes", GITHUB_SIGN_IN_SCOPES];
    const child = spawn("gh", args, { env: scrubbedGhEnv(this.#ghEnv(false).env), stdio: ["pipe", "pipe", "pipe"] });
    this.#child = child;
    let output = "";
    const receive = (chunk: Buffer) => {
      output = `${output}${chunk.toString("utf8")}`.slice(-8_000);
      const found = parseDeviceCode(output);
      if (found && this.#child === child && this.#state.phase === "running" && !this.#state.userCode) {
        this.#state = { phase: "running", message: "", ...found };
        child.stdin?.write("\n");
      }
    };
    child.stdout?.on("data", receive);
    child.stderr?.on("data", receive);
    child.stdin?.on("error", () => { /* Early exit closes the pipe. */ });
    this.#timer = setTimeout(() => {
      if (this.#child !== child) return;
      this.#release(child);
      this.#state = { phase: "timeout", message: "The code expired." };
      child.kill("SIGTERM");
    }, this.#timeoutMs);
    this.#timer.unref();
    child.once("error", () => { if (this.#child === child) { this.#release(child); this.#state = { phase: "unavailable", message: "GitHub CLI could not start." }; } });
    child.once("exit", code => {
      if (this.#child !== child) return;
      this.#release(child);
      this.#expiry = null;
      this.#state = code === 0 ? { phase: "connected", message: "" } : { phase: "failed", message: "GitHub sign-in did not finish." };
      audit({ action: code === 0 ? "github.auth.connected" : "github.auth.failed", actor: "operator (browser)", subject: "github", detail: { mode } });
    });
    return this.status();
  }

  #release(child: ChildProcess): void {
    if (this.#child === child) this.#child = null;
    if (this.#timer) { clearTimeout(this.#timer); this.#timer = null; }
  }

  async cancel(): Promise<GithubAccount> {
    const child = this.#child;
    if (child) { this.#release(child); child.kill("SIGTERM"); this.#state = { phase: "cancelled", message: "Sign-in cancelled." }; }
    return this.status();
  }

  dispose(): void { const child = this.#child; if (child) { this.#release(child); child.kill("SIGTERM"); } }
}
