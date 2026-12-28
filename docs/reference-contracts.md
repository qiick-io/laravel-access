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
| `ActiveUsersContract` | `query(): Builder` of users that count as active. `GateBefore` denies every other user, and `SuperAdminGuard` counts only these |
| `ListsAllGroupRolesContract` | Optional for a group role source. `allRoleIdsFor`: the roles of every live group of the user, in every organisation, for the exclusive super-admin check. With teams on, a source without it withholds every bypass |
| `PrincipalDirectoryContract` | Creates, finds and deactivates principals: `forMember`, `createService`, `instance`, `markErased`, `deactivate`, `isActive`, `activeOwnerChain`. Package default: `EloquentPrincipalDirectory` |
| `PrincipalNarrowingContract` | Optional. `narrow` retires the product's access mirrors in the same transaction when a principal subtree is deactivated or erased. Package default: a no-op |
| `PerimeterActorResolverContract` | Resource grants. `resolve` returns the verified principal and credential binding from authentication, never from client input |
| `ResourceGrantGovernanceContract` | Resource grants. `authorize`, `assertDelegable` and `record`: the product's management policy and its audit, under the write lock. See [governance callbacks](public-api.md#governance-callbacks) |
| `ResourceRoleDelegationContract` | Resource grants. `assertRoleChange`, `assertGroupChange` and `assertPrincipalActivation`: whether the acting user may hand out that authority |
| `ResourceConstraintCompilerContract` | Resource grants, optional per attribute. `constrain` builds the SQL comparison of an `equals` constraint. See [constraint terms](public-api.md#constraint-terms-and-provenance) |
| `StepUpFactorRecoveryContract` | Optional extension implemented by the product's step-up adapter. `factorRecovery()` supplies the policy for replacing a lost factor and any trusted recovery sign-in receipt. See [step-up confirmation](public-api.md#step-up-confirmation) |
| `StepUpProductContract` | Step-up. The product's action policy, its authenticators (password, TOTP, passkey, recovery code, identity provider) and its audit. See [step-up.md](step-up.md) |

Required product bindings (boot fails otherwise): `ActorResolverContract`,
`RoleCatalogContract`, `TwoFactorPolicyContract`, `TwoFactorResponderContract`,
`AuthorizationResponderContract`. Bind `ActiveUsersContract` before resolving `SuperAdminGuard`.
Boot does not require it, but without it a deactivated account keeps its
permissions until its session ends, so `access:check` warns. It covers only
users on the connection, table and key name of its query's model: the product
decides for every other user type.
Package defaults exist for `ContainerActorResolver`,
`SpatiePermissionVocabulary`, `EloquentGroupRoleSource` and `NoTeamContext`.

The full public inventory (classes, config keys, environment variables,
commands, events, tables) and the deprecation policy are in
[public-api.md](public-api.md).
