# Reference: contracts

Normative public API (`@api`) from the binding design §2.2. Package defaults:
`NoTeamContext`, `EloquentGroupRoleSource`, `SpatiePermissionVocabulary` (when
`access.permission_enum` is set). `SpatieTeamContext` is available for products
that enable Spatie teams. This page is the name and duty list for adopters.

| Type | Duty |
| --- | --- |
| `ActorKindEnum` | `WebSession`, `ApiKey`, `OAuthGrant`, `PublicApi`, `Unattended` |
| `ActorContextData` | Kind + optional owner + credential UUID; `isApiActor()` |
| `ActorResolverContract` | Returns the bound context; never reads request input |
| `PermissionVocabularyContract` | `isPermission` / `all` over the product PermissionEnum |
| `RoleCatalogContract` | `superAdminRoleName()` (today `'super-admin'`) |
| `GroupRoleSourceContract` | `roleIdsFor` (instance + legacy unscoped + current-org groups) and `instanceRoleIdsFor` (is_instance only, for super-admin). Soft-deleted / expired memberships excluded. Permission rows for returned role ids load **in the current Spatie team** |
| `TeamContextContract` | `currentId` / `switchTo` (Spatie team id + cache clears). Products that enable teams set `permission.column_names.team_foreign_key` to `organisation_id` (A3) |
| `TwoFactorPolicyContract` | Required / usable factor / any method enabled |
| `TwoFactorResponderContract` | `enrol` / `unavailable` HTTP responses |
| `AuthorizationResponderContract` | `forbidden` HTTP response for permission middleware |
| `ApiActorScopeCheckContract` | Optional. `allows(ActorContextData, permission)`: whether an API actor's credential scopes cover the permission, for `EnsureUserHasPermissionMiddleware` / `AuthorizesWithPermissionTrait`. Unbound → every API actor is denied |
| `ActiveUsersContract` | `query(): Builder` of users that count as active for `SuperAdminGuard` |
| `LegacyGateBeforeContract` | Deprecated, removed in v2 (externa only, design §9). `decide(?Authenticatable, ability, arguments): ?bool`, the product's pre-package `Gate::before`. Required when `access.use_package_gate` is false or `access.gate_shadow` is true |

Required product bindings (boot fails otherwise): `ActorResolverContract`,
`RoleCatalogContract`, `TwoFactorPolicyContract`, `TwoFactorResponderContract`,
`AuthorizationResponderContract`. Bind `ActiveUsersContract` before resolving `SuperAdminGuard`.
Package defaults exist for `ContainerActorResolver`,
`SpatiePermissionVocabulary`, `EloquentGroupRoleSource` and `NoTeamContext`.

The full public inventory (classes, config keys, environment variables,
commands, events, tables) and the deprecation policy are in
[public-api.md](public-api.md).
