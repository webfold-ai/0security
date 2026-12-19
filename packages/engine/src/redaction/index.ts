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
  if (typeof value === "string") return redactText(value, now) as T;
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
    return redactText(text, now);
  } catch {
    return `[REDACTION UNAVAILABLE: ${text.length} chars withheld]`;
  }
}
