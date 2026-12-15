# 0002 Gate before never elevates API actors

## Status

Accepted

## Date

2026-11-22

## Context

Instance super-admins need a Gate bypass for human administration. API keys and OAuth grants must never inherit that bypass, or a stolen key becomes a fleet-wide admin session.

## Decision

The shared `Gate::before` lets an instance super-admin pass only for non-API actors. An API key or OAuth grant receives only its scopes intersected with the owner's current permissions. Jobs and commands with no credential behind them keep the super-admin pass in v1.

## Alternatives considered

- Same bypass for every actor type: rejected; it turns machine credentials into break-glass admins.
- Remove super-admin bypass entirely: rejected; operators still need a narrow elevation path for humans.

## Consequences

Products must enter actor context so the package can tell API actors from session actors. Use-time re-checks remain mandatory for keys and grants.

## Links

- Related: [0005 Exclusive super-admin and key ceiling](0005-exclusive-super-admin-and-key-ceiling.md)
