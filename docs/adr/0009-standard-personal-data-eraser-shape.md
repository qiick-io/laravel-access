# 0009 Standard personal-data eraser shape

## Status

Accepted

## Date

2026-11-24

## Context

Principals and group memberships identify people. Restrict foreign keys mean rows cannot simply disappear when a user is erased.

## Decision

`AccessEraser` follows the fleet eraser shape. It tombstones the person's principals, deletes `user_group_user` rows explicitly, forgets resolver cache entries and never deletes the user row itself. Organisation-scoped runs limit themselves to that organisation's principal and memberships. Full erasure of the user row stays a product orchestrator step in the same transaction.

## Alternatives considered

- Cascade-delete principals from the user row: rejected; keys and audit need stable principal ids or deliberate tombstones.
- Keep `PrincipalDirectory::eraseUser()` as the GDPR entry point: deprecated; orchestrators call the standard eraser instead.

## Consequences

Products open the users/principals transaction before calling the eraser when deleting the user. Reports contain counts only.

## Links

- Fleet: [Shared packages](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0007-shared-packages-cross-cutting.md)
