/**
 * Render `config/agent-profiles.v1.json` from the Telos policy set
 * (`config/telos/agent_profiles.cedar`, the byte-identical pinned copy of
 * webfold-ai/telos `telos-policy/policies/cedar/agent_profiles.cedar`).
 *
 * Two modes, like scripts/sync-pricing.ts:
 *   (default)  check - re-render from the pinned set and compare with the
 *              committed file byte for byte; exit 1 and print the first
 *              difference when the file is stale (the CI face of the
 *              agent-profiles-cedar staleness test).
 *   --write    regenerate the committed file. Nobody hand-types a grant: edit
 *              the Cedar set in Telos, re-pin the copy, run this, review both
 *              in one diff.
 *
 * Run: pnpm profiles:check            (root; or `pnpm --filter @0/engine profiles:check`)
 *      pnpm profiles:render --write   (root; or `pnpm --filter @0/engine profiles:render --write`)
 *
 * Orca item orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR, slice P2 of the 0sec/Strix port.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  PROFILE_FILE_PATH,
  PROFILE_SET_PATH,
  parseAgentProfilesCedar,
  profileSetCounts,
  renderAgentProfilesFile,
} from "../src/agent/agent-profiles-cedar.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const write = process.argv.includes("--write");

const cedar = readFileSync(join(ROOT, PROFILE_SET_PATH), "utf8");
const sets = parseAgentProfilesCedar(cedar);
const rendered = renderAgentProfilesFile(sets);
const committed = readFileSync(join(ROOT, PROFILE_FILE_PATH), "utf8");

if (write) {
  writeFileSync(join(ROOT, PROFILE_FILE_PATH), rendered);
  console.log(`profiles: rendered ${PROFILE_FILE_PATH} from ${PROFILE_SET_PATH} (${[...sets].map(([name, tools]) => `${name} ${tools.size}`).join(", ")}; ${rendered.length} bytes)`);
} else if (rendered === committed) {
  console.log(`profiles: ${PROFILE_FILE_PATH} is current (${Object.entries(profileSetCounts(sets)).map(([name, count]) => `${name} ${count}`).join(", ")})`);
} else {
  const a = rendered.split("\n");
  const b = committed.split("\n");
  const line = a.findIndex((text, index) => text !== b[index]);
  console.error(`profiles: ${PROFILE_FILE_PATH} is STALE against ${PROFILE_SET_PATH} - first difference at line ${line + 1}:`);
  console.error(`  rendered:  ${a[line] ?? "<none>"}`);
  console.error(`  committed: ${b[line] ?? "<none>"}`);
  console.error("run `pnpm profiles:render --write` and review both files in one diff");
  process.exit(1);
}
