# 0001 Authorization package on Spatie Permission

## Status

Accepted

## Date

2026-11-22

## Context

Effective permissions, `Gate::before` and team behaviour were copied across products. Conformance checks alone did not stop drift, including cases where API actors received the wrong elevation path.

## Decision

`qiick/laravel-access` holds the shared authorization core: one `Gate::before`, the effective-permission resolver (roles plus groups, soft-deleted groups excluded), typed actor context, enforced two-factor hooks and related middleware traits. It builds on `spatie/laravel-permission`, Laravel Policies and Gates. It does not invent a second permission engine. Domain rules stay in products and plug in through interfaces.

## Alternatives considered

- Keep only conformance checks and no package: superseded when identical resolvers diverged.
- Replace Spatie with a custom ACL store: rejected; products already depend on Spatie and Policies.

## Consequences

Products bind the published contracts, disable Spatie's automatic Gate registration where the package owns it, and call `AccessContext::enter()` after verifying a credential. Product-specific conditions never land inside the package.

## Links

- Fleet: [Shared packages](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0007-shared-packages-cross-cutting.md)
- Fleet: [Auth contract](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0003-auth-contract-oidc-local-authorization.md)
