# Docs

`qiick/laravel-access` is the shared authorization core for qiick Laravel
products: one `Gate::before`, the effective-permission resolver (direct ∪
group roles), a typed actor context, enforced 2FA middleware and the
`EnsureUserHasPermissionMiddleware` / `AuthorizesWithPermissionTrait` helpers.

## Tutorials

- [Installation and quick start](../README.md) — install the package, register
  its guards and providers, and verify with `php artisan access:check`.
- [Adopting access in a product](adoption.md) — wire up principals, groups,
  roles and the erasure orchestrator.

## How-to guides

- [Resource grants](resource-grants.md) — grant, list and revoke access to
  products and resources.
- [Security checklist](security-checklist.md) — harden an access deployment.

## Reference

- [Public API](public-api.md) — the `@api` surface and the deprecation policy.
- [Reference contracts](reference-contracts.md) — the contracts products bind.
- [Reference schema](reference-schema.md) — the package tables and columns.
- [Dependencies](dependencies.md) — the `composer.json` require tree.

## Explanation

- [Design decisions](decisions/) — dated decisions about scope and the 1.0 gaps.
- [Externa groups rehearsal](externa-groups-rehearsal.md) — migrating externa
  1.x group data to the package schema.
