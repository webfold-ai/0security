---
title: Agent profiles
description: One named, versioned row per agent for MCP grants and approval policy.
---

An agent profile is the committed answer to "what may this agent use". It bundles the MCP servers and tools an agent is granted and its approval policy. An agent runs under exactly one profile, and a change is a reviewed diff of a JSON file - not an edit to a running host.

## The file

`config/agent-profiles.v1.json` is the profile file for the console deployment. It has three parts:

```json
{
  "apiVersion": 1,
  "kind": "AgentProfiles",
  "groups": { "tracker-read": [{ "server": "operately", "tools": ["list_tasks", "get_task"] }] },
  "profiles": {
    "console": {
      "version": 1,
      "description": "The wf-0security console deployment",
      "agents": {
        "console": {
          "mcp": { "groups": ["tracker-read"] },
          "approval": { "policy": "ask", "timeoutSeconds": 300 }
        }
      }
    }
  }
}
```

- **`groups`** are named grant bundles. A grant is `{ "server": "<id>" }` for every tool of a server, or `{ "server": "<id>", "tools": ["<tool>", ...] }` for named tools only.
- **`agents.<name>.mcp`** declares `groups` and/or direct `grants`. Overlapping grants for one server union their tools; a server-wide grant absorbs a narrower one.
- **`approval.policy`** is `ask` (a consent-needing action goes to the operator), `auto` (never asks) or `deny` (refuses it outright). A timeout is a deny.
- **`sandbox` is not a profile field.** The execution profile (`local` or `smolvm`) is a host setting and the network policy belongs to the tool sandbox, so a `sandbox` key is refused as an unknown field rather than stored and ignored.

## Default deny

An agent with no row in the selected profile gets no MCP server and an approval policy of `deny`. It never inherits the console's row by accident.

## Loading

The console reads two variables:

| Variable | Meaning |
| --- | --- |
| `ZERO_AGENT_PROFILES` | Path to the profile file. When unset, the legacy global `ZERO_MCP` applies unchanged (the documented rollback). |
| `ZERO_AGENT_PROFILE` | The one profile name the deployment runs. Required when a profile file is set. |
| `ZERO_AGENT_NAME` | The agent row, default `console`. |

Loading is strict: an unknown field, group, MCP server or tool is refused with a named error, so a typo can never widen a policy. A server the agent has no grant for is never started, and the shared host is wrapped so its tools are invisible and its calls are refused.

## Approval receipts

A consent decision is appended as one JSON line (0600) to `ZERO_APPROVAL_RECEIPT_PATH` (default `~/.0/approval-receipts.jsonl`). A receipt carries the tool name, the advisory risk level, the decision and why it ended (`operator`, `timeout`, `aborted`, `policy-auto`) - never the call arguments or output, so no secret can reach it. `ZERO_APPROVAL_TIMEOUT_SECONDS` (default 300) bounds the wait; a timeout resolves as a deny and removes the request, so a late answer cannot approve a stale action.

## Rollback

Unset `ZERO_AGENT_PROFILES` (and the related variables) and restart: the console returns to the single global `ZERO_MCP` array, exactly as before profiles existed.
