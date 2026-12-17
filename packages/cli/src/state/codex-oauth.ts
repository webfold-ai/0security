/**
 * The Codex (ChatGPT) device sign-in, spoken in-process instead of by the
 * `codex` subprocess. The protocol is the one the open-source Codex CLI uses
 * (measured against Codex CLI 0.172.0 by pointing its hidden
 * `--experimental_issuer` at a local recorder):
 *
 *   POST {issuer}/api/accounts/deviceauth/usercode   {"client_id"}
 *        -> {"device_auth_id", "user_code", "interval"}
 *   the operator opens {issuer}/codex/device and enters the code
 *   POST {issuer}/api/accounts/deviceauth/token      {"device_auth_id","user_code"}
 *        403 while pending -> [authorization_code, _, code_verifier]
 *   POST {issuer}/oauth/token                        (form)
 *        grant_type=authorization_code&client_id&code&code_verifier
 *        &redirect_uri={issuer}/deviceauth/callback
 *        -> {access_token, refresh_token, id_token, expires_in}
 *
 * The token pair is written as auth.json (0400) at ZERO_CODEX_AUTH_JSON_PATH,
 * the file this console's Codex reader already consumes, and loaded into the
 * live env. Refresh stays with the engine's codex-auth runtime, which rotates
 * the refresh token and writes it back to the same file.
 *
 * Chosen over storing the tokens in the team database: the reader already
 * reads this file, the refresh path already writes it back, and no schema or
 * sealed-store change is needed (see the item receipt for the measurement).
 */
import { chmodSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

import { CODEX_OAUTH_CLIENT_ID, CODEX_OAUTH_ISSUER } from "@0/engine/dist/runtime/providers/provider-config.js";

import { maybeLoadCodexAuth } from "../codex-auth.js";
import { sanitizeTuiText } from "./text.js";
import type {
  CodexDeviceAuthSession,
  CodexDeviceAuthUpdate,
  StartCodexDeviceAuthOptions,
} from "./codex-device-auth.js";

/** Bounded transcript, mirroring the subprocess flow. */
const MAX_VISIBLE_LINES = 8;
/** The code is valid 15 minutes; poll past that and the server answers expired. */
const DEFAULT_MAX_WAIT_MS = 15 * 60_000;
/** RFC 8628 default when the server omits `interval`. */
const DEFAULT_INTERVAL_SECONDS = 5;

const VERIFICATION_URL = `${CODEX_OAUTH_ISSUER}/codex/device`;
const USER_CODE_URL = `${CODEX_OAUTH_ISSUER}/api/accounts/deviceauth/usercode`;
const DEVICE_TOKEN_URL = `${CODEX_OAUTH_ISSUER}/api/accounts/deviceauth/token`;
const TOKEN_URL = `${CODEX_OAUTH_ISSUER}/oauth/token`;
const DEVICE_REDIRECT_URI = `${CODEX_OAUTH_ISSUER}/deviceauth/callback`;

/** A minimal fetch shape, so tests can inject a transport without a full Response. */
export interface CodexOAuthResponse {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}

export type CodexOAuthFetch = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal?: AbortSignal },
) => Promise<CodexOAuthResponse>;

export interface CodexOAuthOptions extends StartCodexDeviceAuthOptions {
  /** Injected HTTP transport. Defaults to the global fetch. */
  fetch?: CodexOAuthFetch;
  /** Injected delay. Defaults to a real setTimeout. */
  sleep?: (ms: number) => Promise<void>;
  /** Injected clock. Defaults to Date.now. */
  now?: () => number;
  /** Overall poll deadline. Defaults to 15 minutes. */
  maxWaitMs?: number;
}

interface DeviceCodeGrant {
  deviceAuthId: string;
  userCode: string;
  intervalMs: number;
}

interface CodexTokens {
  access_token: string;
  refresh_token?: string;
  id_token?: string;
  expires_in?: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown, max = 512): string | undefined {
  return typeof value === "string" && value.length > 0 && value.length <= max ? value : undefined;
}

function intervalMs(value: unknown): number {
  const raw = typeof value === "number" ? value : typeof value === "string" ? Number(value) : NaN;
  const seconds = Number.isFinite(raw) && raw > 0 ? Math.min(Math.trunc(raw), 60) : DEFAULT_INTERVAL_SECONDS;
  return seconds * 1000;
}

/** auth.json path: the explicit override, else the Codex CLI default. */
export function codexAuthPath(env: NodeJS.ProcessEnv = process.env): string {
  return env["ZERO_CODEX_AUTH_JSON_PATH"] ?? join(env.HOME ?? homedir(), ".codex", "auth.json");
}

/** The ChatGPT account id, from the ID token's claims (best effort, never required). */
export function accountIdFromIdToken(idToken: string | undefined): string | undefined {
  if (!idToken) return undefined;
  const parts = idToken.split(".");
  if (parts.length !== 3 || parts[1] === undefined) return undefined;
  try {
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as unknown;
    if (!isRecord(claims)) return undefined;
    const direct = text(claims["chatgpt_account_id"]);
    if (direct) return direct;
    const auth = claims["https://api.openai.com/auth"];
    if (isRecord(auth)) {
      const nested = text(auth["chatgpt_account_id"]);
      if (nested) return nested;
    }
    const orgs = claims["organizations"];
    if (Array.isArray(orgs) && isRecord(orgs[0])) return text(orgs[0]["id"]);
    return undefined;
  } catch {
    return undefined;
  }
}

/**
 * Write the auth.json the Codex reader consumes, atomically, 0400.
 * The caller owns the directory (the slot dir is 0700 on the guest).
 */
export function writeCodexAuthFile(authPath: string, tokens: CodexTokens): void {
  const accountId = accountIdFromIdToken(tokens.id_token);
  const payload = {
    OPENAI_API_KEY: null,
    tokens: {
      id_token: tokens.id_token ?? "",
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token ?? "",
      ...(accountId ? { account_id: accountId } : {}),
    },
    last_refresh: new Date().toISOString(),
  };
  mkdirSync(dirname(authPath), { recursive: true, mode: 0o700 });
  const temp = `${authPath}.tmp-${process.pid}-${Date.now()}`;
  writeFileSync(temp, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
  renameSync(temp, authPath);
  chmodSync(authPath, 0o400);
}

/**
 * Start the console-owned Codex sign-in. Returns at once; progress goes through
 * `onUpdate`, success through `onConnected`, and `cancel()` stops it.
 */
export function startCodexOAuthDeviceAuth(options: CodexOAuthOptions): CodexDeviceAuthSession {
  const env = options.env ?? process.env;
  const transport: CodexOAuthFetch =
    options.fetch ?? ((url, init) => (globalThis.fetch as unknown as CodexOAuthFetch)(url, init));
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const now = options.now ?? Date.now;
  const maxWaitMs = options.maxWaitMs ?? DEFAULT_MAX_WAIT_MS;

  const lines: string[] = [];
  const abort = new AbortController();
  let settled = false;
  let cancelled = false;

  const pushLine = (value: string): void => {
    const line = sanitizeTuiText(value);
    if (line.length === 0) return;
    lines.push(line);
    if (lines.length > MAX_VISIBLE_LINES) lines.shift();
  };
  const publish = (phase: CodexDeviceAuthUpdate["phase"], message: string): void => {
    if (settled && phase === "running") return;
    options.onUpdate({ phase, lines: [...lines], message });
  };
  const finish = (phase: CodexDeviceAuthUpdate["phase"], message: string): void => {
    if (settled) return;
    settled = true;
    publish(phase, message);
  };
  const wait = async (ms: number): Promise<void> => {
    if (abort.signal.aborted) return;
    let onAbort: (() => void) | undefined;
    const aborted = new Promise<void>((resolve) => {
      onAbort = () => resolve();
      abort.signal.addEventListener("abort", onAbort, { once: true });
    });
    try {
      await Promise.race([sleep(ms), aborted]);
    } finally {
      if (onAbort) abort.signal.removeEventListener("abort", onAbort);
    }
  };

  const requestDeviceCode = async (): Promise<DeviceCodeGrant> => {
    const response = await transport(USER_CODE_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ client_id: CODEX_OAUTH_CLIENT_ID }),
      signal: abort.signal,
    });
    if (!response.ok) throw new Error(`Codex device code request failed (HTTP ${response.status}).`);
    const body = await response.json();
    if (!isRecord(body)) throw new Error("Codex device code response was not an object.");
    const deviceAuthId = text(body["device_auth_id"]);
    const userCode = text(body["user_code"], 64);
    if (!deviceAuthId || !userCode) throw new Error("Codex device code response was missing a device id or code.");
    return { deviceAuthId, userCode, intervalMs: intervalMs(body["interval"]) };
  };

  const pollOnce = async (grant: DeviceCodeGrant): Promise<{ code: string; verifier: string } | undefined> => {
    const response = await transport(DEVICE_TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ device_auth_id: grant.deviceAuthId, user_code: grant.userCode }),
      signal: abort.signal,
    });
    // 403 (and the RFC's 400/428) mean "keep waiting"; anything else non-2xx is fatal.
    if (!response.ok) {
      if (response.status === 403 || response.status === 400 || response.status === 428) return undefined;
      throw new Error(`Codex device authorization failed with status ${response.status}.`);
    }
    const body = await response.json();
    if (!Array.isArray(body) || body.length < 3) throw new Error("Codex device authorization response was not understood.");
    const code = text(body[0], 4096);
    const verifier = text(body[2], 4096);
    if (!code || !verifier) throw new Error("Codex device authorization response was missing its code.");
    return { code, verifier };
  };

  const exchange = async (grant: { code: string; verifier: string }): Promise<CodexTokens> => {
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: CODEX_OAUTH_CLIENT_ID,
      code: grant.code,
      redirect_uri: DEVICE_REDIRECT_URI,
      code_verifier: grant.verifier,
    });
    const response = await transport(TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: form.toString(),
      signal: abort.signal,
    });
    if (!response.ok) throw new Error(`Codex token exchange failed (HTTP ${response.status}).`);
    const body = await response.json();
    if (!isRecord(body)) throw new Error("Codex token response was not an object.");
    const accessToken = text(body["access_token"], 16384);
    if (!accessToken) throw new Error("Codex token response was missing an access token.");
    return {
      access_token: accessToken,
      ...(text(body["refresh_token"], 16384) ? { refresh_token: text(body["refresh_token"], 16384) } : {}),
      ...(text(body["id_token"], 16384) ? { id_token: text(body["id_token"], 16384) } : {}),
      ...(typeof body["expires_in"] === "number" ? { expires_in: body["expires_in"] as number } : {}),
    };
  };

  const run = async (): Promise<void> => {
    publish("running", "Starting ChatGPT Codex sign-in...");
    const grant = await requestDeviceCode();
    pushLine(VERIFICATION_URL);
    pushLine(grant.userCode);
    publish("running", "Open the link and enter the one-time code to connect your Codex account.");
    const deadline = now() + maxWaitMs;
    const maxPolls = Math.ceil(maxWaitMs / grant.intervalMs) + 5;
    let success: { code: string; verifier: string } | undefined;
    for (let poll = 0; !success; poll++) {
      if (cancelled || abort.signal.aborted) return;
      if (now() >= deadline || poll >= maxPolls) throw new Error("Codex sign-in timed out. Start again.");
      await wait(grant.intervalMs);
      if (cancelled || abort.signal.aborted) return;
      success = await pollOnce(grant);
    }
    if (cancelled || abort.signal.aborted) return;
    const tokens = await exchange(success);
    if (cancelled || abort.signal.aborted) return;
    writeCodexAuthFile(codexAuthPath(env), tokens);
    maybeLoadCodexAuth({ env, home: options.homeDir, force: true });
    if (!env["ZERO_CHATGPT_ACCESS_TOKEN"] && !env["ZERO_CHATGPT_OAUTH_REFRESH_TOKEN"]) {
      throw new Error("Codex returned no readable subscription credential.");
    }
    finish("connected", "ChatGPT Codex subscription connected.");
    options.onConnected();
  };

  void run().then(undefined, (error: unknown) => {
    if (cancelled) return;
    // Provider text can carry codes or token fragments; never forward it.
    finish("failed", error instanceof Error ? error.message : "Codex sign-in failed.");
  });

  return {
    cancel: () => {
      if (settled || cancelled) return;
      cancelled = true;
      abort.abort();
      finish("cancelled", "Codex sign-in cancelled.");
    },
  };
}
