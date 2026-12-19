import { describe, expect, it } from "vitest";
import {
  GITHUB_DEVICE_URL, classifyLoginFailure, missingScopes, parseAuthStatus, parseAuthStatusText, parseDeviceCode, parseGhVersion, parseTokenExpiry,
  resolveGhConfigDir, resolveGithubTokenSlot, scrubbedGhEnv, splitScopes, supportsAuthStatusJson,
} from "./github-gh-output.js";

const status = (entry: Record<string, unknown>) => JSON.stringify({ hosts: { "github.com": [entry] } });
const none = (reason: string) => ({ connected: false, account: null, scopes: [], source: null, reason });

describe("parseDeviceCode", () => {
  it("reads the one-time code and always pins the verification URL", () => {
    const out = "! First copy your one-time code: ab12-CD34\nPress Enter to open https://evil.example/login in your browser...";
    expect(parseDeviceCode(out)).toEqual({ userCode: "AB12-CD34", verificationUrl: GITHUB_DEVICE_URL });
  });
  it("returns null for partial, unrelated or error output", () => {
    expect(parseDeviceCode("")).toBeNull();
    expect(parseDeviceCode("! First copy your one-time code: AB12")).toBeNull();
    expect(parseDeviceCode("error connecting to github.com")).toBeNull();
    expect(parseDeviceCode("code ABCD-1234")).toBeNull();
  });
  it("finds a code that arrives after earlier noise", () => {
    expect(parseDeviceCode(`${"x".repeat(20_000)}\none-time code: ZZZZ-9999\n`)?.userCode).toBe("ZZZZ-9999");
  });
});

describe("gh version gate", () => {
  it("reads the version from gh --version", () => {
    expect(parseGhVersion("gh version 2.46.0 (2024-03-06)\nhttps://github.com/cli/cli/releases/tag/v2.46.0")).toEqual({ major: 2, minor: 46, patch: 0 });
    expect(parseGhVersion("gh version 2.108.0")).toEqual({ major: 2, minor: 108, patch: 0 });
    expect(parseGhVersion("not a version")).toBeNull();
  });
  it("uses the JSON path only from 2.67", () => {
    expect(supportsAuthStatusJson({ major: 2, minor: 46, patch: 0 })).toBe(false);
    expect(supportsAuthStatusJson({ major: 2, minor: 66, patch: 9 })).toBe(false);
    expect(supportsAuthStatusJson({ major: 2, minor: 67, patch: 0 })).toBe(true);
    expect(supportsAuthStatusJson({ major: 2, minor: 108, patch: 0 })).toBe(true);
    expect(supportsAuthStatusJson({ major: 3, minor: 0, patch: 0 })).toBe(true);
    expect(supportsAuthStatusJson(null)).toBe(false);
  });
});

describe("config and token-slot resolution", () => {
  it("prefers GH_CONFIG_DIR, then HOME, then XDG_CONFIG_HOME", () => {
    expect(resolveGhConfigDir({ GH_CONFIG_DIR: "/data/.config/gh", HOME: "/home/u", XDG_CONFIG_HOME: "/xdg" })).toEqual({ dir: "/data/.config/gh", source: "GH_CONFIG_DIR" });
    expect(resolveGhConfigDir({ HOME: "/data/", XDG_CONFIG_HOME: "/xdg" })).toEqual({ dir: "/data/.config/gh", source: "HOME" });
    expect(resolveGhConfigDir({ XDG_CONFIG_HOME: "/xdg/" })).toEqual({ dir: "/xdg/gh", source: "XDG_CONFIG_HOME" });
    expect(resolveGhConfigDir({})).toEqual({ dir: null, source: "none" });
    expect(resolveGhConfigDir({ GH_CONFIG_DIR: "  ", HOME: "" })).toEqual({ dir: null, source: "none" });
  });
  it("uses GH_TOKEN_FILE when set and the deployed slot only when it exists", () => {
    expect(resolveGithubTokenSlot({ GH_TOKEN_FILE: "/run/gh-token" }, () => false)).toEqual({ path: "/run/gh-token", source: "environment" });
    expect(resolveGithubTokenSlot({ HOME: "/data" }, path => path === "/data/slots/github-token")).toEqual({ path: "/data/slots/github-token", source: "default" });
    expect(resolveGithubTokenSlot({ HOME: "/data" }, () => false)).toBeNull();
    expect(resolveGithubTokenSlot({}, () => true)).toBeNull();
  });
});

describe("parseAuthStatus (gh >= 2.67 JSON)", () => {
  it("reads the active account, scopes and source", () => {
    expect(parseAuthStatus(status({ state: "success", active: true, login: "octocat", scopes: "repo, read:org", tokenSource: "keyring" })))
      .toEqual({ connected: true, account: "octocat", scopes: ["repo", "read:org"], source: "cli", reason: null });
  });
  it("marks environment tokens", () => {
    expect(parseAuthStatus(status({ state: "success", active: true, login: "octocat", scopes: "", tokenSource: "GH_TOKEN" })).source).toBe("environment");
    expect(parseAuthStatus(status({ state: "success", active: true, login: "octocat", scopes: "", tokenSource: "GITHUB_TOKEN" })).source).toBe("environment");
  });
  it("separates logged-out, another host and malformed output", () => {
    expect(parseAuthStatus(status({ state: "error", active: true, login: "octocat" }))).toMatchObject({ connected: false, source: null, reason: "logged-out" });
    expect(parseAuthStatus(status({ state: "success", active: false, login: "octocat" }))).toEqual(none("logged-out"));
    expect(parseAuthStatus("not json")).toEqual(none("malformed"));
    expect(parseAuthStatus("{}")).toEqual(none("malformed"));
    expect(parseAuthStatus(JSON.stringify({ hosts: { "github.com": "x" } }))).toEqual(none("malformed"));
    expect(parseAuthStatus(JSON.stringify({ hosts: {} }))).toEqual(none("logged-out"));
    expect(parseAuthStatus(JSON.stringify({ hosts: { "ghe.example.com": [{ state: "success", active: true, login: "octocat" }] } }))).toEqual(none("no-host"));
  });
  it("drops a login that is not a valid GitHub username and reports why", () => {
    expect(parseAuthStatus(status({ state: "success", active: true, login: "a b<script>" }))).toEqual(none("malformed"));
  });
});

describe("parseAuthStatusText (classic output, gh 2.46)", () => {
  const classic = `github.com
  ✓ Logged in to github.com account yokoszn (keyring)
  - Active account: true
  - Git operations protocol: https
  - Token: gho_************************************
  - Token scopes: 'gist', 'read:org', 'repo'
`;
  it("reads the account and scopes from the 2.46 shape", () => {
    expect(parseAuthStatusText(classic)).toEqual({ connected: true, account: "yokoszn", scopes: ["gist", "read:org", "repo"], source: "cli", reason: null });
  });
  it("reads the older 'as' wording and environment tokens", () => {
    const older = `github.com
  ✓ Logged in to github.com as octocat (/home/u/.config/gh/hosts.yml)
  - Token scopes: 'repo'
`;
    expect(parseAuthStatusText(older)).toMatchObject({ connected: true, account: "octocat", scopes: ["repo"], source: "cli" });
    expect(parseAuthStatusText("github.com\n  ✓ Logged in to github.com account octocat (GH_TOKEN)\n  - Token scopes: 'repo'\n")).toMatchObject({ connected: true, source: "environment" });
  });
  it("reports a logged-out login, no host, and unreadable host output distinctly", () => {
    expect(parseAuthStatusText("github.com\n  X Failed to log in to github.com account octocat (keyring)\n  - The token in keyring is invalid.\n")).toEqual(none("logged-out"));
    expect(parseAuthStatusText("You are not logged into any GitHub hosts. To log in, run: gh auth login\n")).toEqual(none("logged-out"));
    expect(parseAuthStatusText("ghe.example.com\n  ✓ Logged in to ghe.example.com account octocat (keyring)\n")).toEqual(none("no-host"));
    expect(parseAuthStatusText("github.com\n")).toEqual(none("malformed"));
    expect(parseAuthStatusText("something went sideways")).toEqual(none("no-host"));
    expect(parseAuthStatusText("")).toEqual(none("no-host"));
  });
  it("never returns the masked token line", () => {
    expect(JSON.stringify(parseAuthStatusText(classic))).not.toContain("gho_");
  });
});

describe("scopes", () => {
  it("splits strings and arrays", () => {
    expect(splitScopes("repo, 'gist'  read:org")).toEqual(["repo", "gist", "read:org"]);
    expect(splitScopes(["repo", 3, "repo"])).toEqual(["repo"]);
    expect(splitScopes(null)).toEqual([]);
  });
  it("reports repo missing only when scopes are known", () => {
    expect(missingScopes(["gist"])).toEqual(["repo"]);
    expect(missingScopes(["repo", "gist"])).toEqual([]);
    expect(missingScopes([])).toEqual([]);
  });
});

describe("misc parsers", () => {
  it("reads token expiry", () => {
    expect(parseTokenExpiry("HTTP/2.0 200 OK\ngithub-authentication-token-expiration: 2026-12-01 00:00:00 UTC\n")).toBe("2026-12-01T00:00:00.000Z");
    expect(parseTokenExpiry("HTTP/2.0 200 OK\n")).toBeNull();
    expect(parseTokenExpiry("github-authentication-token-expiration: soon")).toBeNull();
  });
  it("classifies login failures without echoing them", () => {
    expect(classifyLoginFailure("error validating token: HTTP 401: Bad credentials")).toBe("rejected");
    expect(classifyLoginFailure("failed to write to keyring")).toBe("storage");
    expect(classifyLoginFailure("")).toBe("unknown");
  });
  it("scrubs the sign-in environment", () => {
    const env = scrubbedGhEnv({ PATH: "/bin", HOME: "/h", GH_TOKEN: "x", GITHUB_TOKEN: "y", HTTPS_PROXY: "http://u:p@h", OPENAI_API_KEY: "z" });
    expect(env).toMatchObject({ PATH: "/bin", HOME: "/h", BROWSER: "true" });
    expect(Object.keys(env)).not.toContain("GH_TOKEN");
    expect(Object.keys(env)).not.toContain("GITHUB_TOKEN");
    expect(Object.keys(env)).not.toContain("HTTPS_PROXY");
    expect(Object.keys(env)).not.toContain("OPENAI_API_KEY");
  });
});
