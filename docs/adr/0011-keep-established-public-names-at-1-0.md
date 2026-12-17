# 0011 Keep established public names at 1.0

## Status

Accepted

## Date

2026-12-17

## Context

The fleet naming rules ask for a role suffix on every class (`Service`, `Action`, `Data`, `Trait`), interfaces ending in `Contract`, and booleans prefixed with `is`, `has`, `can` or `should`. The public API freezes at 1.0.0. The pre-1.0 naming review left 27 public classes without a role suffix, and several boolean config keys without a prefix. Products already import these names from the release candidates.

## Decision

The names stay as they are and become part of the 1.0 contract:

- **Classes.** The 27 classes listed under [Excepted classes](#excepted-classes). `AccessEraser`, `AccessExporter` and `ErasureReport` are also the names the fleet erasure and export contracts prescribe.
- **Config keys.** Boolean keys in `config/access.php` keep the Laravel config style (`enabled`, `schedule`, `breach_check`, `mfa_required`, `organisation_required`, `trust_api_guard_in_console`, the `migrations.*` switches). The naming rules preserve framework names and wire contracts, and a published config file is one.

Every interface already ends in `Contract`, and the package spells `organisation` throughout. New public classes, interfaces, enums and traits follow the role suffix rules. `tests/Arch/PublicApiTest.php` scans every `@api` declaration in `src/`: it fails on a class without a role suffix that is not listed below, on a listed class that no longer exists, on an interface, enum or trait without its suffix, and when this list and `legacyPublicClassNames` in `tests/Arch/naming-architecture.php` differ.

## Excepted classes

- `Qiick\Access\EffectivePermissionResolver`
- `Qiick\Access\Erasure\AccessEraser`
- `Qiick\Access\Erasure\ErasureReport`
- `Qiick\Access\ExclusiveSuperAdmin`
- `Qiick\Access\Export\AccessExporter`
- `Qiick\Access\GateBefore`
- `Qiick\Access\Laravel\AccessContext`
- `Qiick\Access\Laravel\AccessSchema`
- `Qiick\Access\Laravel\ActorPayloadStamper`
- `Qiick\Access\Laravel\CarriesActorContext`
- `Qiick\Access\Laravel\ContainerActorResolver`
- `Qiick\Access\Laravel\EloquentGroupRoleSource`
- `Qiick\Access\Laravel\NoTeamContext`
- `Qiick\Access\Laravel\SpatiePermissionVocabulary`
- `Qiick\Access\Laravel\SpatieTeamContext`
- `Qiick\Access\Laravel\SpatieTeamQueueBoundary`
- `Qiick\Access\Principals\EloquentPrincipalDirectory`
- `Qiick\Access\Principals\PrincipalCeiling`
- `Qiick\Access\SuperAdminGuard`
- `Qiick\Access\Testing\AssertsGroupTablesSchema`
- `Qiick\Access\Testing\AssertsPrincipalsSchema`
- `Qiick\Access\Testing\AssertsRolesSchema`
- `Qiick\Access\Testing\AssertsSpatieTeamSchema`
- `Qiick\Access\Testing\DirectPermissionCheckScanner`
- `Qiick\Access\Testing\ProbeAbility`
- `Qiick\Access\Testing\ResourcePerimeterScanner`
- `Qiick\Access\Testing\TrustApiGuardInConsole`

## Alternatives considered

- Rename before 1.0.0 with deprecated aliases: rejected. Every product would change imports, container bindings, `use` statements for traits and published config for no change in behaviour, and the aliases would then be frozen as well.
- Rename only the most visible names (`GateBefore`, `SuperAdminGuard`): rejected; a half-renamed surface is harder to learn than a consistent older one.

## Consequences

The list is closed: it may shrink in a major release, never grow. A rename in 2.0 ships with an alias and an `UPGRADING.md` entry.

## Links

- [Public API](../public-api.md)
- Fleet: [Fleet conventions](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0008-fleet-conventions.md)
