# ADR 0002: Immutable releases, rollback as a new release, hash-chained audit log

- Status: Accepted
- Date: 2026-12-13

## Context

Builders need a one-command rollback, and auditors need to know exactly what ran in production
and who changed it. Mutable deployment records make both harder: a rollback that rewrites the
"current" row loses the story of what happened.

## Decision

- Every production deploy, promotion and rollback appends a `releases` row with the canonical
  manifest JSON, its SHA-256, the git SHA and the principal. Versions are monotonic per app.
- `UPDATE` and `DELETE` on `releases` and `audit_log` are blocked by SQLite triggers.
- A rollback creates a new version that copies the target release's manifest and git SHA and
  records `rollback_from_version`. The app's active pointer moves to the new version.
- Each audit entry stores the previous entry's hash and its own SHA-256 over its fields, forming
  a chain. `verify_audit_chain()` recomputes it and is exposed in `idp status`.
- Release write, active-pointer update and audit append happen in one transaction.

## Consequences

- History is complete and ordered; "what was live at time T" is a simple query.
- Triggers stop accidental edits, and the hash chain detects deliberate edits by someone with
  raw file access (tested by dropping a trigger and editing a row).
- The chain proves integrity, not authenticity: an attacker able to rewrite the whole file can
  recompute every hash. Production setups should ship entries to write-once storage or sign
  periodic checkpoints.
- SQLite fits a starter and single-node control plane; a multi-node deployment should move the
  same model to Postgres.
