# The Telos policy set, pinned

`agent_profiles.cedar` here is a byte-identical copy of
`telos-policy/policies/cedar/agent_profiles.cedar` in [webfold-ai/telos](https://github.com/webfold-ai/telos):
the one definition of which MCP tools each agent may use. One Cedar permit per profile, the tool
list as the policy's own text, Cedar's default deny behind all of it. The distillation table and the
port plan are `docs/0sec-strix-port.md` in that repository (Orca item 891, Operately task
`orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR`).

This repository consumes the set, it does not define it:

- `config/agent-profiles.v1.json` is **rendered** from this copy (`pnpm profiles:render --write`) and
  never edited by hand. `pnpm profiles:check` and the engine test `agent-profiles-cedar.test.ts`
  re-render and compare byte for byte.
- At load the console checks the profile file against this copy (`ZERO_AGENT_POLICY_SET`; unset, this
  file beside the profile file) and refuses a row or a grant the set does not carry
  (`docs/src/content/docs/agent-profiles.md`).

| file | sha256 |
| --- | --- |
| `agent_profiles.cedar` (this copy) | `5be1cb81ea47775634bc41172b1f2115adf5fcbba92bdd94e17cab567a66b326` |
| `../agent-profiles.v1.json` (rendered from it) | `5e8cdc8987c80faba0bc4ba527881a294374e1891fffb80a59bfdf948dee8924` |

Pinned from webfold-ai/telos PR #69 (branch `yokoszn/p2-891-record-corrections`, the P2 slice there;
the sha256 above is the pin): the policy text — every non-comment line — is the one telos main
1efc223f carries (slice one, PR #68); that PR re-states the header comment for this consumption. Per profile, the set grants console 94 tools, code 42, security 39,
discovery 37, verify 41, report 51.

## Regenerate the profile file

```sh
pnpm profiles:check            # exit 1 and name the first difference when the file is stale
pnpm profiles:render --write   # regenerate config/agent-profiles.v1.json from this copy
```

The renderer is `packages/engine/src/agent/agent-profiles-cedar.ts` (the parser mirrors the Rust
drift test's extraction in telos-policy, marker for marker); `packages/engine/scripts/render-agent-profiles.ts`
is the command.

## Change a grant (re-pin)

1. Edit the Cedar set in webfold-ai/telos on a branch; its drift test will be red until its fixture
   is the regenerated consumer (step 4).
2. Copy that file over `agent_profiles.cedar` byte for byte, comments included (`sha256sum` must
   match the telos file's), and update the table above.
3. `pnpm profiles:render --write`; review both files in one diff.
4. Copy the regenerated `config/agent-profiles.v1.json` over
   `telos-policy/tests/fixtures/agent-profiles.v1.json` on the telos branch.
5. Open both pull requests; they land together, each on its own review.
