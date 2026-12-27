# Security checklist: properties and the tests that cover them

This page numbers the security properties the package must keep: `AC1`–`AC17`
for access decisions, the fleet checks `C7`, `C29` and `C30`, and `P1`–`P9`
for principals. Code comments and test names use these ids.
Each row names the test that fails when the property breaks, so 1.0
checklist item 2 can be checked line by line. Test names are quoted from the
`it()` description, after the file in `tests/`. **Product** marks a property
only a product can prove (its own code or data); the fleet conformance
catalogue in `tests/Conformance` runs those checks in the product, and the
package ships the helper named in the row. **Partial** marks a property whose
package test covers only part of it.

| # | Property | Covering test | Status |
| --- | --- | --- | --- |
| AC1 | Exactly one `Gate::before`, and it is `GateBefore`; Spatie's permission check method off | `Feature/GateBeforeBootTest` › registers exactly one Gate::before callback that is GateBefore (AC1); `Feature/BootChecksPhpUnitTest` › fails when register_permission_check_method is anything but boolean false | Covered |
| AC2 | Super-admin web session passes a `false` probe; the same user behind a key, a grant or the public door does not | `Unit/GateBeforeTest` › abstains unconditionally for API actors even when they are super-admin (AC2); `Feature/Testing/ProbeAbilityTest` › passes for a super-admin web session and fails behind every API actor kind (AC2) | Covered |
| AC3 | A Policy-backed ability is never pre-empted by super-admin | `Unit/GateBeforeTest` › abstains for Policy-backed abilities so super-admin cannot pre-empt (AC3) | Covered |
| AC4 | The actor kind cannot be forged by request input | `Unit/ContainerActorResolverTest` › keeps the API guard signal when forged input claims web (AC4); › never reads request input when resolving a bound API actor; › ignores forged request input when nothing is bound; › ignores forged request input when a web session is bound | Covered |
| AC5 | A job dispatched by a key request is still an API actor in the worker | `Feature/ActorJobPropagationTest` › re-binds the stamped API actor when a database queue worker runs the job (AC5) | Covered |
| AC6 | An owner who loses a permission: the next key request is refused | `Feature/EnsureUserHasPermissionTest` › denies an API actor as soon as its owner loses the permission (AC6) | Covered |
| AC7 | Group-only permissions are visible through `can()` in a web session | `Feature/EnsureUserHasPermissionTest` › shows a group-only permission through can() in a web session (AC7), with a bound web session; the group roles come from a stubbed `GroupRoleSourceContract`, whose SQL `Feature/EloquentGroupRoleSourceTest` proves on four engines | Covered |
| Group role boundary | Groups contribute and accept only global roles and roles defined in their own organisation when teams are enabled | `Feature/Resources/ResourcePerimeterTest` › restricts group permission resolution to roles within each group's boundary; rejects out-of-scope group role pivots before mutating assignments | Covered by the database matrix |
| RT33 | The resolver limits effective roles and permissions from product group sources to the current team and global roles | `Feature/Resources/ResourcePerimeterTest` › RT33 keeps product group sources within the active role boundary; checks the role boundary again when loading group permissions | Covered by the database matrix |
| AC8 | A group-only permission still works on an API path, within the scopes | `Feature/EnsureUserHasPermissionTest` › lets a group-only permission of the owner through on an API path, within the scopes (AC8), and refused outside them | Partial: a product Policy test proves the Policy path; the scanner (AC9) only rejects the forbidden calls |
| AC9 | No `->can(<PermissionEnum>)` in Policies, no unlisted direct `hasPermission()` | `Unit/Testing/DirectPermissionCheckScannerTest` › flags ->can() with the permission enum inside a Policy, however the enum is named (AC9); › flags an unlisted direct hasPermission() outside Policies with its site | Covered (the product runs the scanner) |
| AC10 | 2FA: required and unsatisfied → enrol; exempt route → through; API actor → through | `Unit/EnsureTwoFactorIsEnabledTest` › returns enrol when 2FA is required and unsatisfied (AC10); › passes through exempt route names including wildcards (AC10); › passes through API actors without enrolment (AC10) | Covered |
| AC11 | No cache leak across requests or jobs | `Feature/GateBeforeScopedResolverTest` › does not leak resolver cache across consecutive request scopes after a demotion (AC11); `Feature/SuperAdminGuardScopeTest` › forgets a super-admin verdict of the previous scope after a demotion (#66) (with #67); `Feature/ResolverBoundaryFlushTest` › flushes the resolver when a job starts (AC11); › flushes the resolver when a job ends or fails (AC11) ; `Feature/OctaneSandboxTest` (Octane sandbox simulation, #69) | Covered (Octane by a sandbox simulation, not a running Octane server) |
| AC12 | Boot fails when a required binding is missing | `Feature/BootChecksPhpUnitTest` › fails when a required product binding is missing (AC12) | Covered |
| AC13 | `events_enabled` is true, and a role detach clears the resolver in the same request | `Feature/BootChecksPhpUnitTest` › fails when permission.events_enabled is not true (AC13); `Feature/EnsureUserHasPermissionTest` › clears the cached permission of a user whose role is detached in the same request (AC13) | Covered |
| AC14 | With teams on: `team_foreign_key = organisation_id` and uuid team columns | `Unit/AssertsSpatieTeamSchemaTest` › fails when teams are on and team_foreign_key is not organisation_id (AC14); › fails on PostgreSQL when organisation_id is not uuid (AC14) | Partial: the uuid check runs on PostgreSQL only, and its fixture breaks all three columns at once; the product runs `AssertsSpatieTeamSchema` |
| AC15 | A membership grants roles only from its start instant up to its expiry instant | `Feature/EloquentGroupRoleSourceTest` › ignores memberships whose expires_at is in the past (AC15); › gives no instance role, so no super-admin, through an expired instance membership (AC15); › grants group roles from the start instant until the expiry instant | Covered |
| AC16 | Role, group and membership activity entries carry no bigint id | — | Product: the package writes no activity entries |
| AC17 | The group migrations create the three tables on four engines and change no Spatie table | `Feature/GroupTablesMigrationTest` › creates the package group tables with membership windows, leaving Spatie tables alone (AC17) (CI: SQLite, PostgreSQL, MySQL, MariaDB); `Unit/AssertsGroupTablesSchemaTest` › passes AC17 when the package migration shape is present; › fails AC17 when a required pivot index is missing | Partial: "no Spatie table changed" compares the columns of a stand-in `roles` table only |
| C7 | A soft-deleted group grants nothing | `Feature/EloquentGroupRoleSourceTest` › excludes soft-deleted groups so they grant nothing (C7) | Covered |
| C29 | No organisation bleed: the team id keys the cache, `switchTo()` clears it | `Feature/EffectivePermissionResolverTeamFilterTest` › drops the resolver cache on a team switch so a revoked permission is not served when the team returns (C29); › ignores roles and permissions relations loaded under another team; `Unit/EffectivePermissionResolverTest` › keys the cache by team id so a switchTo forces a fresh resolve; `Unit/SpatieTeamContextTest` › unsets roles and permissions on the authenticated user and flushes the resolver | Covered |
| C30 | Instance super-admin only through the global role or an `is_instance` group | `Feature/EffectivePermissionResolverTeamFilterTest` › ignores the team filter for a global super-admin assigned in no current team (C30); › does not mint an instance super-admin from a team-local role named super-admin; › detects super-admin when the global role arrives only through an instance group; › ignores a team-local role named super-admin that arrives through an instance group | Covered |
| C31 | Super-admin stands alone in every team. Mixed holders have their bypass withheld. Effective and scheduled assignments are protected, and mixing them with other roles rolls back the write | `Feature/ExclusiveSuperAdminTest` › withholds the bypass from a mixed holder that skipped write(), and reports it; › withholds the bypass for an ordinary role in another team as well; › keeps a mixed holder out of an ordinary admin's reach; › rolls a refused sync back to the roles held before, without a caller transaction; › rolls a shared group write back for every member when one member breaks the rule; › refuses an ordinary admin who turns a mixed holder into an effective super-admin; › rejects mixing scheduled super-admin and other roles in either write order; › protects a scheduled super-admin and lets only a super-admin cancel the membership; › gives a write without an actor no super-admin authority while someone acts; `Unit/EffectivePermissionResolverTest` › withholds the bypass under teams when the group source cannot list every organisation ; `Feature/Console/CheckAccessCommandTest` › lists the users who hold super-admin together with other roles (C31) | Partial: the product routes its writes through `ExclusiveSuperAdmin::write()` |
| P1 | One principal per membership, no NULL hole | `Feature/PrincipalsMigrationTest` › allows one principal per user and organisation, and one per user at instance level (P1); `Feature/AssertsPrincipalsSchemaTest` › fails on the NULL hole of a unique index on (organisation_id, user_id) (P1) | Covered |
| P2 | No instance-level principal by mistake when organisations are required | `Feature/PrincipalsMigrationTest` › enforces the organisation rule and the instance singleton when organisations are required (P2, P3); `Feature/Principals/PrincipalDirectoryTest` › refuses an organisation-less membership when organisations are required (P2) | Covered |
| P3 | One instance principal per type, also under a race | `Feature/Principals/PrincipalDirectoryTest` › gives concurrent processes one instance principal and one membership principal (P1, P3); › keeps instance principals singletons and only for declared types (P3) | Covered |
| P4 | A deactivated or expired principal, or one whose owner is, is inactive at use time | `Feature/Principals/PrincipalDirectoryTest` › reports a principal active only when it, and every owner up the chain, is (P4, P7) | Partial: deleting an owner row sets `owner_principal_id` to NULL and leaves an unowned, possibly active service (owners are deactivated, never deleted, in the supported flows); rejecting the key at use time is `qiick/laravel-api-keys` |
| P5 | Deleting a principal never erases its keys or audit | — | Out of scope: the `api_keys` restrict FK is `qiick/laravel-api-keys` |
| P6 | Deleting an organisation never cascades principals | `Feature/AssertsPrincipalsSchemaTest` › fails when an organisation with principals can be deleted (P6) | Partial: the FK refusal; the product's organisation deletion job (deactivate principals, revoke keys, then delete) is the product's to prove |
| P7 | A user deleted from `users` leaves no live `user` principal | `Feature/Principals/PrincipalDirectoryTest` › reports a principal active only when it, and every owner up the chain, is (P4, P7); `Feature/PrincipalsMigrationTest` › refuses to delete a user who still has a principal, and keeps principals when their owner or creator goes | Covered |
| P8 | No ownership cycle; the owner chain stops at eight | `Feature/Principals/PrincipalDirectoryTest` › refuses an owner whose chain is cyclic or deeper than eight (P8); › accepts an owner chain of seven and refuses one of eight with the exact message (P8) | Covered |
| P9 | Config and schema never drift | `Feature/AssertsPrincipalsSchemaTest` › fails when the config requires organisations but the schema does not enforce them (P2, P9); › fails when a declared instance type is not a singleton (P3, P9) | Covered |
| PW1 | Passwords follow NIST SP 800-63B-4: length only (15 by default, counted in characters), at least 64 allowed, no composition rules, the local blocklist always, Have I Been Pwned only when turned on | `Feature/Passwords/PasswordPolicyTest` | Covered |
| PW2 | New hashes are Argon2id; legacy bcrypt hashes verify and are rehashed on sign-in; no other algorithm verifies and nothing stores a bcrypt hash | `Feature/Passwords/PasswordHashingTest` | Covered |
| PW3 | `access:check` fails without Argon2id, rehash on sign-in or a known policy, and warns about a non-compliant `Password::defaults()` in production | `Feature/Console/CheckAccessCommandTest` | Covered |
| T1 | The four fakes refuse construction in an application that is not running unit tests | `Unit/Testing/PackageTestSupportTest` › refuses to build a fake in an application outside a unit-test run | Partial: an application that runs with `APP_ENV=testing` counts as a unit-test run |
| U1 | `access:check` warns when no `ActiveUsersContract` tells deactivated accounts apart | `Feature/Console/CheckAccessCommandTest` › warns when deactivated accounts cannot be told apart | Partial: the product binds the contract; the package does not check which user models the query covers |
| S1 | Step-up verify and callback requests without a live attempt never lock the account's state, and once a limit is reached later ones write nothing, on the database cache too. Concurrent requests that cross a limit together can each still write | `Http/StepUpTest` › a request without a live attempt never locks the state row; › refused step-up requests write nothing on the database cache | Covered |

Frozen behaviour in [public-api.md](public-api.md) and its tests: the
vocabulary ceiling (`Feature/Principals/PrincipalCeilingTest`,
`Feature/EnsureUserHasPermissionTest` › gives an API actor of a super-admin
owner the permission vocabulary within its scopes), the Gate's no-arguments
rule (`Unit/GateBeforeTest` › does not grant a permission when arguments are
present even without a Policy), tombstones
(`Feature/Principals/PrincipalDirectoryTest` › never overwrites a
deactivated principal, so an erased tombstone stays erased; ›
preserves the membership tombstone when a product soft-deletes and restores
a user) and the connection-name boot check (`Feature/BootChecksPhpUnitTest`
› fails when a database connection reports a name other than its key).

Summary: 22 covered (AC11 once #67 and #72 merge), 5 partial (AC8, AC14, AC17, P4, P6), 2 product or out of scope (AC16, P5), 0 gap.

## Resource grant conformance

The resource engine fixtures in `tests/Feature/Resources/ResourcePerimeterTest.php`
run on SQLite, MySQL, MariaDB and PostgreSQL. They verify complete grant
composition, unsupported effects, live role and membership boundaries,
credential ceilings, field filtering, registry activation, transactional
audit and mirror failures, privacy operations, and a selective plan over
one million records. The protected builder refuses unscoped hydration and
reload after revocation. The fixture injects unscoped reads, late filtering
and legacy ACL reads and checks that the reusable conformance checks flag
them. Products run the same kit against their own production inventory.

`tests/Feature/Resources/RedTeamPerimeterTest.php` checks that the protected
builder refuses joined and raw hydration, that the scanner flags aliased
and interpolated SQL, and that read permissions cannot authorize bulk writes
through Eloquent or its base query. Its transaction cases cover unrelated
tenant and subject writes, instance-group dependencies, idempotent membership,
freshness connection recovery, and a required retry after committed revocation.
The scale cases exercise distinct grants and sparse equality, prefix and ordinal
lookups in mixed keyset pages.

The package delegation tests cover ordinary grant creation and replacement,
group enrollment and restore, role changes and principal activation with
independently verified authority. They verify closed failure when actor,
terms, role or membership windows disagree and confirm that the audited
provisioning decision is explicit.
