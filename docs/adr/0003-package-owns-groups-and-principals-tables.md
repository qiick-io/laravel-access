# 0003 Package owns groups and principals tables

## Status

Accepted

## Date

2026-11-22

## Context

An early design left group tables to products. Every product already had near-identical `user_groups` tables, and principals were about to be copied the same way.

## Decision

Package migrations load `user_groups`, `user_group_user`, `user_group_role` and `principals` (plus package lock tables). Table names are fixed, not configurable. Spatie's own tables stay Spatie's. `principals.organisation_id` uses restrict on delete. Expired group memberships are kept. Pre-stable products recreate onto the package tables; released Externa adopts additively without data loss.

## Alternatives considered

- Reference schema only, product-owned tables: superseded; copies were already drifting.
- Cascade organisation deletes into principals: rejected; offboarding must revoke credentials and keep evidence deliberately.

## Consequences

Products delete duplicate create migrations and point foreign keys at the package tables. Optional future tables publish under a tag; none are required for 1.0 beyond the loaded set.

## Links

- Fleet: [Fleet core schema](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0005-fleet-core-schema.md)
- Related: [0004 Standard names; Spatie tables untouched](0004-standard-names-spatie-tables-untouched.md)
