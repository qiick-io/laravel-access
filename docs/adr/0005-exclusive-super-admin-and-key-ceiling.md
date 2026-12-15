# 0005 Exclusive super-admin and key ceiling

## Status

Accepted

## Date

2026-11-26

## Context

A user who held only the super-admin role could not create API keys, because the owner ceiling counted assigned permissions and ignored Gate bypass. Forms also allowed super-admin beside other roles, which hid who was actually elevated.

## Decision

Super-admin is exclusive: a user holds that role alone, or any combination of other roles, never both. Writes go through a locked exclusive assignment helper; reads fail closed if a mixed state appears. For a super-admin owner, the API key ceiling is the product's permission vocabulary. API actors still never receive the Gate bypass; keys still need their own scopes.

## Alternatives considered

- Treat super-admin as just another assignable role beside others: rejected; it obscures elevation and produced empty ceilings.
- Copy every permission onto the super-admin role row: rejected; bypass would still disagree with assigned permissions.

## Consequences

Role UIs disable other roles when super-admin is selected. Demotion clears the vocabulary ceiling on the next key use.

## Links

- Related: [0002 Gate before never elevates API actors](0002-gate-before-never-elevates-api-actors.md)
