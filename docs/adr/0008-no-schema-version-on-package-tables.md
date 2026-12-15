# 0008 No schema_version on package tables

## Status

Accepted

## Date

2026-12-01

## Context

Fleet convention F8 asks for `schema_version` when a stored row format can change. Access tables are plain relational data, and an unused version column would freeze forever at 1.0.

## Decision

`user_groups`, `user_group_user`, `user_group_role`, `principals` and `access_locks` carry no `schema_version`. Product-owned `metadata` JSON is stored opaque; a product that versions metadata keeps the version inside that JSON.

## Alternatives considered

- Add `schema_version` everywhere for consistency: rejected; it would describe nothing and create a migration contract that cannot be dropped without a major.
- Version enum columns: rejected; new enum values stay additive under the wire-format rule.

## Consequences

If a later release stores a serialized payload or fingerprint, that change adds `schema_version` with a forward-only migration.

## Links

- Fleet: [Fleet conventions](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0008-fleet-conventions.md)
