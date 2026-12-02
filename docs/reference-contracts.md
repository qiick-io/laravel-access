# Reference: contracts

Normative public API (`@api`). Package defaults:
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
| `GroupRoleSourceContract` | `roleIdsFor` (instance + legacy unscoped + current-org groups) and `instanceRoleIdsFor` (is_instance only, for super-admin). Excludes inactive memberships and deleted groups. With teams enabled, each group can contribute global roles and roles defined in its own organisation. The resolver limits effective group role IDs, names and permissions to global role definitions and those in the current team |
| `GroupRoleWriteSourceContract` | Optional extension for custom sources and decorators. Provides all current group roles, scheduled group and instance roles, membership locks, and current reads for super-admin write checks |
| `TeamContextContract` | `currentId` / `switchTo` (Spatie team id + cache clears). Products that enable teams set `permission.column_names.team_foreign_key` to `organisation_id` |
| `TwoFactorPolicyContract` | Required / usable factor / any method enabled |
| `TwoFactorResponderContract` | `enrol` / `unavailable` HTTP responses |
| `AuthorizationResponderContract` | `forbidden` HTTP response for permission middleware |
| `ApiActorScopeCheckContract` | Optional. `allows(ActorContextData, permission)`: whether an API actor's credential scopes cover the permission, for `EnsureUserHasPermissionMiddleware` / `AuthorizesWithPermissionTrait`. Unbound → every API actor is denied |
| `ActiveUsersContract` | `query(): Builder` of users that count as active for `SuperAdminGuard` |

Required product bindings (boot fails otherwise): `ActorResolverContract`,
`RoleCatalogContract`, `TwoFactorPolicyContract`, `TwoFactorResponderContract`,
`AuthorizationResponderContract`. Bind `ActiveUsersContract` before resolving `SuperAdminGuard`.
Package defaults exist for `ContainerActorResolver`,
`SpatiePermissionVocabulary`, `EloquentGroupRoleSource` and `NoTeamContext`.

The full public inventory (classes, config keys, environment variables,
commands, events, tables) and the deprecation policy are in
[public-api.md](public-api.md).
