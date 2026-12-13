# AGENTS.md for Leave Planner

This file onboards AI coding agents working on `leave-planner`, an internal business app hosted on
the platform. Read it fully before changing code or `idp.yaml`.

## Ground rules

- `idp.yaml` is the contract with the platform. Keep it valid: run `idp validate idp.yaml`
  after every edit and fix every error before proposing a change.
- Never put secret values in `idp.yaml`, source code, or commit messages. Declare variable
  names under `env_vars` (UPPER_SNAKE_CASE) and ask a human to set the values.
- Only bind connectors from the approved catalog below, with the smallest scopes that work.
  Anything else is rejected by policy (default-deny); do not work around it.
- Ship through a preview first: `idp preview idp.yaml --pr <number> --branch <branch>`.
  Production deploys, promotions and rollbacks are human decisions; propose them, do not run
  them on your own.
- Keep the owner (`people-ops`) informed in the pull request description.

## Approved connectors

| Connector | Protocol | Allowed scopes | Purpose |
| --- | --- | --- | --- |
| `analytics-warehouse` | mcp | read | Read-only governed SQL metrics queries over MCP. |
| `chat-notify` | rest | write | Outbound approval and alert messages over REST. |
| `crm-accounts` | mcp | read, write | Customer account lookup and note updates over MCP. |
| `docs-search` | mcp | read | Internal knowledge base semantic search over MCP. |
| `erp-ledger` | rest | read | Read-only financial ledger lookup over REST. |
| `hr-directory` | rest | read | Employee and department directory over REST. |
| `ticketing-hub` | mcp | read, write | IT and operations incident queue over MCP. |

## Useful commands

```bash
idp validate idp.yaml                 # schema + policy check, no state change
idp validate idp.yaml --env preview   # check against preview rules
idp preview idp.yaml --pr 12 --branch feature/x --git-sha abc1234
idp status leave-planner                    # releases, previews and audit integrity
```

## Definition of done

1. `idp validate idp.yaml` reports `allowed: true` with no errors.
2. Tests for the change pass locally.
3. A preview exists for the pull request and its URL is in the description.
