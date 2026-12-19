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
 * Window for one call into the core. The detector's cost grows faster than
 * linearly on a single very long token, so a pathological multi-megabyte run
 * could otherwise block the event loop for minutes (measured: a 60,000-char
 * dash run took seconds, 120,000 took ~58s).
 */
export const REDACTION_WINDOW = 2048;
/** Overlap between windows: any secret at most this long is seen whole. */
export const REDACTION_OVERLAP = 1024;

/**
 * Redacted spans of one window, aligned against the original.
 *
 * The core replaces a span with the marker and leaves everything else
 * byte-identical, so the pieces around the markers are substrings of the
 * input in order. Prefix pieces are matched from the start and every later
 * piece from the end, which can only make a span larger than the true one -
 * never smaller - so an ambiguous alignment over-redacts instead of leaking.
 */
function redactedSpans(original: string, redacted: string): Array<[number, number]> {
  if (redacted === original) return [];
  const parts = redacted.split(REDACTION_MARKER);
  if (parts.length < 2) return [[0, original.length]];
  const first = parts[0]!;
  if (!original.startsWith(first)) return [[0, original.length]];

  const starts = new Array<number>(parts.length).fill(0);
  let nextStart = original.length;
  for (let index = parts.length - 1; index >= 1; index -= 1) {
    const part = parts[index]!;
    if (part.length === 0) {
      starts[index] = nextStart;
      continue;
    }
    const from = Math.max(0, nextStart - part.length);
    const found = original.lastIndexOf(part, from);
    if (found < first.length) return [[0, original.length]];
    starts[index] = found;
    nextStart = found;
  }

  const spans: Array<[number, number]> = [];
  let cursor = first.length;
  for (let index = 1; index < parts.length; index += 1) {
    const end = starts[index]!;
    if (end > cursor) spans.push([cursor, end]);
    cursor = end + parts[index]!.length;
  }
  if (parts[parts.length - 1]!.length === 0 && cursor < original.length) {
    spans.push([cursor, original.length]);
  }
  return spans;
}

/**
 * Redact a long string through the same core in overlapping windows and merge
 * the redacted spans. A secret no longer than {@link REDACTION_OVERLAP} is
 * fully inside at least one window; longer secrets are still covered by the
 * local passes that run before this one, and an over-long token is over-redacted
 * rather than split.
 */
export function redactTextBounded(
  text: string,
  options: { window?: number; overlap?: number; now?: number } = {},
): string {
  const now = options.now ?? Date.now();
  const window = Math.max(64, options.window ?? REDACTION_WINDOW);
  const overlap = Math.min(Math.max(0, options.overlap ?? REDACTION_OVERLAP), window - 1);
  if (text.length <= window) return redactText(text, now);

  const step = window - overlap;
  const spans: Array<[number, number]> = [];
  for (let start = 0; start < text.length; start += step) {
    const end = Math.min(start + window, text.length);
    const chunk = text.slice(start, end);
    for (const [from, to] of redactedSpans(chunk, redactText(chunk, now))) {
      spans.push([start + from, start + to]);
    }
    if (end === text.length) break;
  }

  spans.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: Array<[number, number]> = [];
  for (const span of spans) {
    const last = merged[merged.length - 1];
    if (last && span[0] <= last[1]) last[1] = Math.max(last[1], span[1]);
    else merged.push([span[0], span[1]]);
  }

  let out = "";
  let cursor = 0;
  for (const [from, to] of merged) {
    if (from > cursor) out += text.slice(cursor, from);
    out += REDACTION_MARKER;
    cursor = Math.max(cursor, to);
  }
  return out + text.slice(cursor);
}
