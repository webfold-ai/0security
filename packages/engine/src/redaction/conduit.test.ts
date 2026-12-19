import { describe, expect, it } from "vitest";
import { REDACTION_MARKER, redactText, redactTextBounded, redactValue } from "./index.js";

/** Clearly synthetic values: a label plus a deterministic tail, never a real credential. */
const SYNTHETIC = {
  github: "ghp_SYNTHETICa1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
  aws: "AKIASYNTHETIC0000000",
  openai: "sk-SYNTHETIC0123456789abcdefghij",
  password: "SYNTHETIC-pa55w0rd-not-real",
  bearer: "SYNTHETIC-bearer-0123456789abcdef",
};

function expectRedacted(text: string): void {
  const out = redactText(text);
  expect(out).toContain(REDACTION_MARKER);
  for (const value of Object.values(SYNTHETIC)) {
    expect(out).not.toContain(value);
  }
}

describe("the output-redaction core (conduit/redact wasm)", () => {
  it("redacts provider-prefixed synthetic tokens", () => {
    expectRedacted(`leaked ${SYNTHETIC.github}`);
    expectRedacted(`leaked ${SYNTHETIC.aws}`);
    expectRedacted(`leaked ${SYNTHETIC.openai}`);
  });

  it("redacts URL userinfo and keeps the host", () => {
    const out = redactText(`https://deploy:${SYNTHETIC.password}@example.test/hook`);
    expect(out).toContain("example.test");
    expect(out).toContain(REDACTION_MARKER);
    expect(out).not.toContain(SYNTHETIC.password);
  });

  it("redacts a Bearer header", () => {
    const out = redactText(`Authorization: Bearer ${SYNTHETIC.bearer}`);
    expect(out).toContain(REDACTION_MARKER);
    expect(out).not.toContain(SYNTHETIC.bearer);
  });

  it("walks JSON-shaped values, redacting strings and keeping structure", () => {
    const out = redactValue({
      stdout: `token ${SYNTHETIC.github}`,
      exitCode: 0,
      nested: [`https://x:${SYNTHETIC.password}@example.test`, { ok: true }],
    });
    expect(out.exitCode).toBe(0);
    expect(out.nested[1]).toEqual({ ok: true });
    expect(JSON.stringify(out)).not.toContain(SYNTHETIC.github);
    expect(JSON.stringify(out)).not.toContain(SYNTHETIC.password);
    expect(JSON.stringify(out)).toContain(REDACTION_MARKER);
  });

  it("is idempotent", () => {
    const once = redactText(`a ${SYNTHETIC.github} b`);
    expect(redactText(once)).toBe(once);
  });

  it("bounds work on a pathological long token", () => {
    const start = Date.now();
    const out = redactTextBounded("a-".repeat(40_000));
    expect(Date.now() - start).toBeLessThan(2000);
    // The guard redacts the whole pathological run; it never skips it.
    expect(out).toBe(REDACTION_MARKER);
  });

  it("redacts a provider token longer than 2,000 chars without keeping a tail", () => {
    const longStripe = `${["sk", "live"].join("_")}_SYNTHETIC${"A".repeat(2100)}`;
    expect(longStripe.length).toBeGreaterThan(2000);
    const out = redactTextBounded(`before ${longStripe} after`);
    expect(out).not.toContain(longStripe);
    expect(out).not.toContain("SYNTHETICAAAA");
    expect(out).toContain(REDACTION_MARKER);
  });

  it("redacts a multi-line PEM key longer than 2,000 chars", () => {
    const line = `SYNTHETIC${"A".repeat(55)}`;
    const pem = `-----BEGIN RSA PRIVATE KEY-----\n${Array.from({ length: 35 }, () => line).join("\n")}\n-----END RSA PRIVATE KEY-----`;
    expect(pem.length).toBeGreaterThan(2000);
    const out = redactTextBounded(pem);
    expect(out).not.toContain("SYNTHETIC");
    expect(out).toContain(REDACTION_MARKER);
  });
});

/**
 * 200 shapes that are not secrets. Deterministic, so a regression is a stable
 * count rather than a flaky sample.
 */
function nonSecretShapes(): string[] {
  let state = 0x5eed;
  const random = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  };
  const hex = (length: number): string =>
    Array.from({ length }, () => "0123456789abcdef"[random() % 16]).join("");
  const base64 = (length: number): string =>
    Array.from({ length }, () => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[random() % 64]).join("");

  const shapes: string[] = [];
  for (let i = 0; i < 9; i++) {
    shapes.push(hex(64)); // sha256
    shapes.push(hex(40)); // full commit sha
    shapes.push(hex(7 + (i % 6))); // short commit sha
    shapes.push(`${hex(8)}-${hex(4)}-4${hex(3)}-a${hex(3)}-${hex(12)}`); // UUID
    shapes.push(`${base64(43)}=`); // base64 digest
    shapes.push(`sha512-${base64(86)}==`); // lockfile integrity hash
    shapes.push(`sha256:${hex(64)}`); // OCI digest
    shapes.push(`guest-${100 + i}`); // Proxmox guest id
    shapes.push(`ct-${5900 + i}`); // container id
    shapes.push(`v0.${49 + (i % 3)}.${i}`); // version
    shapes.push(`${1 + (i % 20)}.${i}.${i + 1}-rc.${i % 4}`); // semver
    shapes.push(`^${1 + (i % 3)}.${i}.0`); // range
    shapes.push(`2026-12-${String(10 + i).padStart(2, "0")}T0${i % 10}:00:00.000Z`); // timestamp
    shapes.push(`192.0.2.${10 + i}`); // documentation address
    shapes.push(`198.51.100.${10 + i}`);
    shapes.push(`203.0.113.${10 + i}`);
    shapes.push(`packages/engine/src/agent/tool-${i}.ts`); // path
    shapes.push(`#${hex(6)}`); // colour
    shapes.push(`0${hex(25).toUpperCase()}`); // ULID-shaped
    shapes.push(`1${hex(26).toUpperCase()}`); // KSUID-shaped
  }
  // Named non-secret identifiers and documentation placeholders.
  shapes.push(
    "token_count", "cache_key", "PWD", "API_KEY=${GITHUB_TOKEN}", "********",
    "YOUR_API_KEY_HERE", "sk-placeholder", "X-Correlation-Id",
    "tool_call_completed", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "dev@example.test", "api.example.test", "refs/heads/webfold/v0.49.0",
    '{"token_count":42,"cache_key":"abc123"}', "/home/user/project",
    "1,095,390 bytes", ":8443", "node:24.0.0", "pnpm@10.12.1", "192.0.2.0/24",
  );
  expect(shapes).toHaveLength(200);
  return shapes;
}

describe("no false positives", () => {
  it("leaves 200 non-secret shapes untouched", () => {
    const shapes = nonSecretShapes();
    const changed = shapes.filter((shape) => redactText(shape) !== shape);
    expect(changed).toEqual([]);
  });
});
