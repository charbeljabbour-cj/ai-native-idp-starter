# ADR 0001: Default-deny connector registry enforced in code

- Status: Accepted
- Date: 2026-12-13

## Context

Internal apps become risky mostly through their integrations: a CRM write scope, a finance
ledger, an outbound messaging hook. When AI coding agents write much of the code, the number of
apps and the speed of change both go up, and reviewing every integration by hand stops scaling.

## Decision

The platform keeps a catalog of governed connectors. Each entry fixes the protocol (MCP or REST)
and the maximum scopes an app may request. The policy engine rejects, with a stable error code:

- any connector not in the catalog (`UNAPPROVED_CONNECTOR`),
- a protocol that differs from the catalog (`CONNECTOR_PROTOCOL_MISMATCH`),
- any scope the catalog does not allow (`CONNECTOR_SCOPE_DENIED`),
- the same connector declared twice (`DUPLICATE_CONNECTOR`).

An empty catalog means no integrations are possible. The catalog is data passed into
`PolicyConfig`, so platform teams can load it from their own source of truth.

## Consequences

- Adding an integration is a platform change reviewed once, not a per-app review.
- Agents receive actionable, machine-readable errors and the generated `AGENTS.md` lists the
  catalog, so they can self-correct without a human.
- The catalog becomes a bottleneck if the platform team is slow to add entries; teams need a
  documented request path.
