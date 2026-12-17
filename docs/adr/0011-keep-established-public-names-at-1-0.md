# 0011 Keep established public names at 1.0

## Status

Accepted

## Date

2026-12-17

## Context

The fleet naming rules ask for a role suffix on every class (`Service`, `Action`, `Data`, `Trait`), interfaces ending in `Contract`, and booleans prefixed with `is`, `has`, `can` or `should`. The public API freezes at 1.0.0. The pre-1.0 naming review left 27 public classes and traits without a role suffix, and several boolean config keys without a prefix. Products already import these names from the release candidates.

## Decision

The names stay as they are and become part of the 1.0 contract:

- **Classes and traits.** The 27 names in `legacyPublicClassNames` of `tests/Arch/naming-architecture.php`, among them `GateBefore`, `SuperAdminGuard`, `EffectivePermissionResolver`, `AccessExporter`, `AccessEraser` and the `Testing\Asserts*` traits. `AccessEraser`, `AccessExporter` and `ErasureReport` are also the names the fleet erasure and export contracts prescribe.
- **Config keys.** Boolean keys in `config/access.php` keep the Laravel config style (`enabled`, `schedule`, `breach_check`, `mfa_required`, `organisation_required`, `trust_api_guard_in_console`, the `migrations.*` switches). The naming rules preserve framework names and wire contracts, and a published config file is one.

Every interface already ends in `Contract`, and the package spells `organisation` throughout. New public classes, traits and interfaces follow the role suffix rules; the naming architecture test fails on a new unlisted name.

## Alternatives considered

- Rename before 1.0.0 with deprecated aliases: rejected. Every product would change imports, container bindings, `use` statements for traits and published config for no change in behaviour, and the aliases would then be frozen as well.
- Rename only the most visible names (`GateBefore`, `SuperAdminGuard`): rejected; a half-renamed surface is harder to learn than a consistent older one.

## Consequences

The list is closed: it may shrink in a major release, never grow. A rename in 2.0 ships with an alias and an `UPGRADING.md` entry.

## Links

- [Public API](../public-api.md)
- Fleet: [Fleet conventions](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0008-fleet-conventions.md)
