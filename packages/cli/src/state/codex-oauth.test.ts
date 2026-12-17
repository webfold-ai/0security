import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { CodexDeviceAuthUpdate } from "./codex-device-auth.js";
import { startCodexOAuthDeviceAuth, type CodexOAuthFetch, type CodexOAuthResponse } from "./codex-oauth.js";

const directories: string[] = [];

function temporaryHome(): string {
  const home = mkdtempSync(join(tmpdir(), "0-codex-oauth-"));
  directories.push(home);
  return home;
}

afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function reply(value: unknown, status = 200): CodexOAuthResponse {
  return { ok: status >= 200 && status < 300, status, json: async () => value };
}

/** A JWT-shaped id token with the given claims (no signature is ever checked here). */
function idToken(claims: Record<string, unknown>): string {
  const part = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `e30.${part}.sig`;
}

interface Scripted {
  fetch: CodexOAuthFetch;
  calls: { url: string; body: string }[];
}

/** Answers by URL; `deviceToken` is a queue so a pending poll can precede success. */
function scripted(deviceToken: CodexOAuthResponse[], token: CodexOAuthResponse): Scripted {
  const calls: { url: string; body: string }[] = [];
  const fetch: CodexOAuthFetch = async (url, init) => {
    calls.push({ url, body: init.body });
    if (url.endsWith("/deviceauth/usercode")) {
      return reply({ device_auth_id: "device-1", user_code: "ABCD-EFGH", interval: "1" });
    }
    if (url.endsWith("/deviceauth/token")) return deviceToken.shift() ?? reply({}, 403);
    if (url.endsWith("/oauth/token")) return token;
    return reply({ error: "not found" }, 404);
  };
  return { fetch, calls };
}

function waitFor(check: () => boolean, timeoutMs = 2000): Promise<void> {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const tick = () => {
      if (check()) return resolve();
      if (Date.now() - started > timeoutMs) return reject(new Error("timed out"));
      setTimeout(tick, 5);
    };
    tick();
  });
}

describe("startCodexOAuthDeviceAuth", () => {
  it("runs the measured device flow and writes auth.json 0400", async () => {
    const home = temporaryHome();
    const authPath = join(home, "slots", "codex-auth.json");
    const env: NodeJS.ProcessEnv = { HOME: home, ZERO_CODEX_AUTH_JSON_PATH: authPath };
    const { fetch, calls } = scripted(
      [reply({}, 403), reply(["auth-code", "ignored", "verifier"])],
      reply({ access_token: "access-1", refresh_token: "refresh-1", id_token: idToken({ chatgpt_account_id: "acct-1" }), expires_in: 3600 }),
    );
    const updates: CodexDeviceAuthUpdate[] = [];
    let connected = false;
    const session = startCodexOAuthDeviceAuth({
      env,
      homeDir: home,
      fetch,
      sleep: async () => {},
      onUpdate: (update) => updates.push(update),
      onConnected: () => { connected = true; },
    });
    expect(session).toBeDefined();
    await waitFor(() => connected);
    const stored = JSON.parse(readFileSync(authPath, "utf8")) as { tokens: Record<string, string> };
    expect(stored.tokens.access_token).toBe("access-1");
    expect(stored.tokens.refresh_token).toBe("refresh-1");
    expect(stored.tokens.account_id).toBe("acct-1");
    expect(statSync(authPath).mode & 0o777).toBe(0o400);
    expect(env.ZERO_CHATGPT_ACCESS_TOKEN).toBe("access-1");
    expect(updates.flatMap((u) => u.lines).join("\n")).toContain("https://auth.openai.com/codex/device");
    expect(updates.flatMap((u) => u.lines).join("\n")).toContain("ABCD-EFGH");
    const exchanged = calls.find((call) => call.url.endsWith("/oauth/token"));
    expect(exchanged?.body).toContain("code=auth-code");
    expect(exchanged?.body).toContain("code_verifier=verifier");
    expect(exchanged?.body).toContain("client_id=app_EMoamEEZ73f0CkXaXp7hrann");
    expect(exchanged?.body).toContain(`redirect_uri=${encodeURIComponent("https://auth.openai.com/deviceauth/callback")}`);
  });

  it("fails cleanly when the device code request is refused", async () => {
    const home = temporaryHome();
    const updates: CodexDeviceAuthUpdate[] = [];
    startCodexOAuthDeviceAuth({
      env: { HOME: home },
      homeDir: home,
      fetch: async () => reply({ error: "nope" }, 500),
      sleep: async () => {},
      onUpdate: (update) => updates.push(update),
      onConnected: () => { throw new Error("must not connect"); },
    });
    await waitFor(() => updates.some((u) => u.phase === "failed"));
    expect(updates.at(-1)?.message).not.toContain("nope");
  });

  it("fails cleanly on a malformed authorization response", async () => {
    const home = temporaryHome();
    const updates: CodexDeviceAuthUpdate[] = [];
    const { fetch } = scripted([reply({ code: "not-an-array" })], reply({}));
    startCodexOAuthDeviceAuth({
      env: { HOME: home },
      homeDir: home,
      fetch,
      sleep: async () => {},
      onUpdate: (update) => updates.push(update),
      onConnected: () => { throw new Error("must not connect"); },
    });
    await waitFor(() => updates.some((u) => u.phase === "failed"));
  });

  it("fails cleanly when the token exchange is refused", async () => {
    const home = temporaryHome();
    const updates: CodexDeviceAuthUpdate[] = [];
    const { fetch } = scripted([reply(["auth-code", "x", "verifier"])], reply({ error: "invalid_grant" }, 401));
    startCodexOAuthDeviceAuth({
      env: { HOME: home },
      homeDir: home,
      fetch,
      sleep: async () => {},
      onUpdate: (update) => updates.push(update),
      onConnected: () => { throw new Error("must not connect"); },
    });
    await waitFor(() => updates.some((u) => u.phase === "failed"));
  });

  it("cancels without writing a file or connecting", async () => {
    const home = temporaryHome();
    const authPath = join(home, "slots", "codex-auth.json");
    const updates: CodexDeviceAuthUpdate[] = [];
    let connected = false;
    const { fetch } = scripted([], reply({}));
    const session = startCodexOAuthDeviceAuth({
      env: { HOME: home, ZERO_CODEX_AUTH_JSON_PATH: authPath },
      homeDir: home,
      fetch,
      // Never resolves: the poll waits until cancel() aborts it (no spin, no OOM).
      sleep: () => new Promise<void>(() => {}),
      onUpdate: (update) => updates.push(update),
      onConnected: () => { connected = true; },
    });
    await waitFor(() => updates.some((u) => u.lines.length > 0));
    session.cancel();
    await waitFor(() => updates.some((u) => u.phase === "cancelled"));
    expect(connected).toBe(false);
    expect(existsSync(authPath)).toBe(false);
  });
});
