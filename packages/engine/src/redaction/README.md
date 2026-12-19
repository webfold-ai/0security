# The output-redaction wasm core

`conduit-redact.wasm` is the fleet's one output-redaction function, compiled to
`wasm32-unknown-unknown` and called through `conduit.ts`. No detector is
implemented in TypeScript: this directory is a binding, not a second core.

## Provenance

| | |
| --- | --- |
| Source repository | `webfold-ai/telos` |
| Source revision | `cc6867a949239ba088b4da2e9635826a239ace34` |
| Core crate | `conduit-redact` 0.1.0 (`conduit/redact`) |
| Binding crate | `conduit-redact-wasm` 0.1.0 (`conduit/redact/wasm`, `cdylib`) |
| Detector dependency | `pii-core` (terredactal) at `b9ec6403f0b2a8a18a170f82af8bee12bfb35b55`, `default-features = false` |
| Target | `wasm32-unknown-unknown`, release |
| Artifact | `conduit-redact.wasm`, 1,094,502 bytes |
| SHA-256 | `5a19f97a7ea3003993bf99342d4f9f85649fa8ed245f28376256714d953fca96` |

The artifact was built from the revision above with the binding's own release
profile (`opt-level = "s"`, `lto`, `strip`, `codegen-units = 1`) and checked with
the binding's probe: 400 of 400 caretaker ULIDs kept, all credential controls
redacted, no trap. The build remaps its host paths
(`--remap-path-prefix`), so the artifact contains no build-host path.

## The ABI

`conduit-redact-wasm` exports exactly:

| export | signature | meaning |
| --- | --- | --- |
| `lw_alloc` | `(len: usize) -> *mut u8` | a buffer the host writes UTF-8 input into |
| `lw_free` | `(ptr: *mut u8, len: usize)` | free a buffer from `lw_alloc` with the same length |
| `lw_redact_output_at` | `(ptr: *const u8, len: usize, now_unix_ms: u64) -> usize` | redact; returns the output length, or `usize::MAX` when the input is not UTF-8 |
| `lw_output_ptr` | `() -> *const u8` | start of the last successful output |

## The clock is the host's

`wasm32-unknown-unknown` has no clock and `SystemTime::now()` panics there, so
the core is entered through `redact_output_at`: the loader passes
`BigInt(Date.now())` and the core reads no clock of its own. A trap, a missing
export or `usize::MAX` is `RedactionUnavailableError`; callers never fall back
to the unredacted input.
