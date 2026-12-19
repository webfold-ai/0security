/**
 * The output-redaction seam: every place text leaves the process calls
 * {@link redactText} (one wasm core, see `conduit.ts`) before it is written,
 * sent to a model, or persisted.
 */
import { redactText, REDACTION_MARKER, RedactionUnavailableError } from "./conduit.js";

export { redactText, REDACTION_MARKER, RedactionUnavailableError };

/**
 * Redact every string inside a JSON-shaped value (object keys are structure,
 * not content, and are kept). Numbers, booleans and null pass through. Used
 * where a tool result or a database row is persisted as a whole.
 */
export function redactValue<T>(value: T, now: number = Date.now()): T {
  if (typeof value === "string") return redactTextBounded(value, { now }) as T;
  if (Array.isArray(value)) return value.map((item) => redactValue(item, now)) as T;
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      out[key] = redactValue(item, now);
    }
    return out as T;
  }
  return value;
}

/**
 * Redact text for a seam that must keep running: on failure it returns the
 * refusal marker instead of the input. A caller that can refuse the write
 * should use {@link redactText} directly and propagate the error.
 */
export function redactOrWithhold(text: string, now: number = Date.now()): string {
  try {
    return redactTextBounded(text, { now });
  } catch {
    return `[REDACTION UNAVAILABLE: ${text.length} chars withheld]`;
  }
}

/**
 * Longest run of non-whitespace characters the core is asked to inspect in
 * one piece. The detector's cost grows faster than linearly with the length
 * of a single unbroken token (measured: a 60,000-char dash run took seconds,
 * 120,000 took ~58s), so an unbounded call on a pathological token can block
 * the event loop for minutes.
 */
export const REDACTION_MAX_RUN = 4096;

/**
 * Redact through the same core, with a conservative guard for pathological
 * tokens.
 *
 * Any whitespace-free run longer than {@link REDACTION_MAX_RUN} is replaced
 * wholesale by the marker BEFORE the core runs. That is a size guard, not a
 * second detector: it never decides a run is clean, so a secret inside it
 * cannot survive, and the work the core sees is bounded. Everything else -
 * including a multi-line PEM key or a long provider token whose runs are
 * shorter than the cap - goes to the unbounded core in one call, so no secret
 * is ever split across calls.
 *
 * The cost is over-redaction of a legitimate unbroken run longer than the cap
 * (a minified document, a huge base64 blob). That is the documented trade: an
 * opaque token that large is redacted rather than risked.
 */
export function redactTextBounded(
  text: string,
  options: { maxRun?: number; now?: number } = {},
): string {
  const now = options.now ?? Date.now();
  const maxRun = Math.max(64, options.maxRun ?? REDACTION_MAX_RUN);
  const guarded = text.length > maxRun
    ? text.replace(/\S+/g, (run) => (run.length > maxRun ? REDACTION_MARKER : run))
    : text;
  return redactText(guarded, now);
}
