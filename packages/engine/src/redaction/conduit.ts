/**
 * The one output-redaction function: `conduit/redact` (with terredactal's
 * detector) compiled to wasm32, called through the reference binding's ABI.
 *
 * The crate lives in the telos repository (`conduit/redact`), its reference
 * wasm32 binding is `conduit/redact/wasm` (`conduit-redact-wasm`), and this
 * file is only the TypeScript side of that ABI - no detector is implemented
 * here. See `README.md` beside this file for the pinned revision and the
 * artifact digest.
 *
 * The ABI (from the binding's `src/lib.rs`):
 *   - `lw_alloc(len) -> ptr`
 *   - `lw_free(ptr, len)`
 *   - `lw_redact_output_at(ptr, len, now_unix_ms) -> out_len` (`usize::MAX`
 *     when the input is not UTF-8)
 *   - `lw_output_ptr() -> ptr`
 *
 * The clock is the host's: `redact_output_at` is the only entry compiled for
 * wasm32 (the core's `SystemTime::now()` read is not), so this loader always
 * passes `Date.now()` as a `BigInt`.
 */
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** The marker the core writes over every detected secret. */
export const REDACTION_MARKER = "[REDACTED]";

/** Redaction could not run. Callers must refuse the write, never fall back. */
export class RedactionUnavailableError extends Error {
  constructor(reason: string, options?: { cause?: unknown }) {
    super(`output redaction unavailable: ${reason}`, options);
    this.name = "RedactionUnavailableError";
  }
}

interface ConduitExports {
  readonly memory: WebAssembly.Memory;
  lw_alloc(len: number): number;
  lw_free(ptr: number, len: number): void;
  lw_redact_output_at(ptr: number, len: number, nowUnixMs: bigint): number;
  lw_output_ptr(): number;
}

/** `usize::MAX` as the wasm32 ABI returns it: the input was not UTF-8. */
const NOT_UTF8 = 0xffffffff;

/**
 * Where the wasm artifact can be, by build shape:
 *   - source / `packages/engine/dist`: beside this module;
 *   - the bundled CLI: esbuild puts this module in `dist/chunks/`, and the
 *     artifact is copied to `dist/chunks/redaction/`;
 *   - a bundle that keeps this module at the output root: `dist/redaction/`.
 */
const CANDIDATES = [
  "./conduit-redact.wasm",
  "./redaction/conduit-redact.wasm",
  "../redaction/conduit-redact.wasm",
] as const;

function locateArtifact(): string {
  for (const candidate of CANDIDATES) {
    const path = fileURLToPath(new URL(candidate, import.meta.url));
    if (existsSync(path)) return path;
  }
  throw new RedactionUnavailableError(
    `conduit-redact.wasm is not beside the module (looked for ${CANDIDATES.join(", ")})`,
  );
}

let loaded: ConduitExports | undefined;

function conduit(): ConduitExports {
  if (loaded) return loaded;
  let instance: WebAssembly.Instance;
  try {
    const bytes = readFileSync(locateArtifact());
    instance = new WebAssembly.Instance(new WebAssembly.Module(bytes), {});
  } catch (error) {
    if (error instanceof RedactionUnavailableError) throw error;
    throw new RedactionUnavailableError("the wasm artifact did not load", { cause: error });
  }
  const exports = instance.exports as unknown as Partial<ConduitExports>;
  for (const name of ["memory", "lw_alloc", "lw_free", "lw_redact_output_at", "lw_output_ptr"] as const) {
    if (exports[name] === undefined) {
      throw new RedactionUnavailableError(`the wasm artifact does not export ${name}`);
    }
  }
  loaded = exports as ConduitExports;
  return loaded;
}

/**
 * Redact one UTF-8 string at the output seam. Throws
 * {@link RedactionUnavailableError} on a missing artifact, a trap or a
 * non-UTF-8 result; it never returns the input because redaction failed.
 *
 * `now` is milliseconds since the Unix epoch. It only bounds the ULID window
 * (an id minted up to a day ahead of now is still recognised), so it is passed
 * in rather than read in the core.
 */
export function redactText(text: string, now: number = Date.now()): string {
  if (text.length === 0) return text;
  const core = conduit();
  const input = Buffer.from(text, "utf8");
  const ptr = core.lw_alloc(input.byteLength);
  if (ptr === 0) throw new RedactionUnavailableError("lw_alloc returned null");
  try {
    new Uint8Array(core.memory.buffer, ptr, input.byteLength).set(input);
    let length: number;
    try {
      length = core.lw_redact_output_at(ptr, input.byteLength, BigInt(Math.trunc(now)));
    } catch (error) {
      throw new RedactionUnavailableError("the wasm call trapped", { cause: error });
    }
    if (length === NOT_UTF8) throw new RedactionUnavailableError("the input was not UTF-8");
    if (length === 0) return "";
    // The output buffer may have grown during the call, so read it after it
    // returned rather than before.
    return Buffer.from(new Uint8Array(core.memory.buffer, core.lw_output_ptr(), length)).toString("utf8");
  } finally {
    core.lw_free(ptr, input.byteLength);
  }
}
