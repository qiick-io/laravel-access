# 2026-12-01: no schema_version on the package tables

Coordinator decision before the release candidate, after the 2026-12-01
pre-RC consistency audit asked laravel-access to either add `schema_version`
to `user_groups` and `principals` or write down why it has none.

## Decision

The package tables (`user_groups`, `user_group_user`, `user_group_role`,
`principals`, `access_locks`) carry no `schema_version` column. This is the
answer laravel-settings and laravel-outbound give for their tables: a column
is added only where a consumer reads a versioned row format.

## Why

- Fleet convention F8 asks for `schema_version` on a row "whose stored format
  can change (a serialized payload, a fingerprint)". No row here has one:
  every column is a plain relational value (ids, names, enum strings, UUIDs,
  dates, booleans) whose meaning the schema itself fixes.
- `metadata` is product-owned JSON. The package stores it as given and never
  reads its shape, so a package-side row version would describe nothing; a
  product that versions its metadata keeps the version inside it.
- Enum-like columns (`type`, `source`, `deactivation_reason`) keep their
  stored values across releases (wire format rule); new values are additive
  and need no row version.
- An unused column in a schema frozen at 1.0 costs every install space and a
  migration contract the package could never drop without a major.

## Consequences

- If a later release stores a serialized payload or a fingerprint in one of
  these tables, that change adds `schema_version` (`unsignedSmallInteger`,
  default `1`) with a new forward-only migration, as F8 describes.
- `docs/public-api.md` (Tables) points here.
