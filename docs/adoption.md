# Adoption

## Password sign-in

Wrap the entire custom `Fortify::authenticateUsing()` callback, starting
before account lookup and continuing through verification, eligibility checks
and any rehash. For example, given the product's existing `$authenticate`
callback, which receives the request and returns `?User`:

```php
use Illuminate\Http\Request;
use Laravel\Fortify\Fortify;
use Qiick\Access\Passwords\PasswordSignInTimeboxService;

Fortify::authenticateUsing(fn (Request $request) => app(PasswordSignInTimeboxService::class)
    ->authenticate(fn () => $authenticate($request)));
```

Return `null` for ordinary rejected credentials, including an unknown account
and a wrong password. The wrapper pads failures and exceptions and returns
successful credential checks as soon as the callback completes. Enforce the
login rate limiter before entering the callback so throttled requests do not
hold a worker for the padding delay. Fortify's default pipeline runs the login
limiter before credential checks. Its two-factor redirect action calls the same
custom callback when it validates the password.

The wrapper reads `auth.timebox_duration` in microseconds. It accepts finite
numbers and numeric strings, truncates fractional microseconds, and clamps to
`500_000`–`5_000_000` (500 ms to 5 s). Missing or invalid values use `500_000`.
Publish an integer within that range in the product's `config/auth.php`, including
when it comes from an environment variable. The Laravel session guard, Fortify
and password brokers can read the same key independently. The package's bounds
apply only inside the wrapper.

A failed Argon2id check can perform a second verification for passwords stored
before NFKC normalisation. **If those two verifications and the rest of the
failure path exceed the budget, the Timebox provides no padding for that
callback.** Measure both verification passes on the slowest deployment class
under expected load and leave headroom for account lookup and other failure-side
work. Include the highest Argon2id memory and time costs already present in
stored hashes, legacy bcrypt, and directory latency when the callback also
handles LDAP. Verify that unknown accounts and local failures with both
verification paths fit within the same budget and get a generic response. Raise
the budget within the supported range when these checks overrun it. If work
still overruns at 5 s, bring the failure path within the budget before relying
on the wrapper to equalize sign-in timing.

## Original rollout order

The beta rollout plan started with package `0.1.0-beta.3`, followed by
**excubia-app**, signaculum-core, instituta-core and **externa-core**.
Each product was then to adopt `qiick/laravel-api-keys`.

## Authorization setup

Each product:

1. Binds `ActorContextData` after credential verification (`AccessContext::enter`).
2. Binds `PermissionVocabularyContract`, `RoleCatalogContract`, `GroupRoleSourceContract` (default
   Eloquent), `TeamContextContract` (`SpatieTeamContext` with Spatie teams, else the default `NoTeamContext`), the 2FA policy and
   responder, and the authorization responder.
3. Sets `permission.register_permission_check_method` to `false` and
   `permission.events_enabled` to `true`.
4. Replaces its resolver copy, 2FA middleware, permission middleware and
   FormRequest trait, and `Gate::before` closure with this package (see
   "Permission middleware and FormRequest trait" below).
5. Rewrites Policy `$actor->can(PermissionEnum…)` calls to the resolver.
6. Lists remaining direct `hasPermission()` call sites in `qiick-standards.json`
   (`access.direct_checks`) with reason, decision link and `review_by`.

Jobs dispatched while an API actor is bound receive that actor automatically
(queue payload stamp via `ActorPayloadStamper`). Prefer
`Illuminate\Contracts\Queue\ShouldBeEncrypted` on those jobs when the queue
store is not encrypted end-to-end. `CarriesActorContext` via `through()` remains
available for explicit opt-in. The package never calls
`Queue::createPayloadUsing(null)`, so other payload hooks (including Laravel's
`illuminate:log:context`) keep working.

Organisation-scoped work must call `TeamContextContract::switchTo(...)` itself inside
the job (or middleware). Async workers start with a cleared Spatie team id so
job 2 never inherits job 1; a sync-connection job nested under a request
restores the request team afterwards and does not wipe it mid-request.

Under PHPUnit, `runningInConsole()` is always true, so the API-guard signal is
ignored by default. Product tests that need the guard path should call
`Qiick\Access\Testing\TrustApiGuardInConsole::enable()` (sets
`access.trust_api_guard_in_console`) and `disable()` in tearDown. The resolver
honours that flag only when `app()->environment('testing')` is true.

The package ships migrations for fixed table names `user_groups`,
`user_group_user` and `user_group_role` (with `public_id`, `metadata`,
membership `starts_at` and `expires_at`, nullable `organisation_id`, `is_instance`,
and the identity-provider columns `source`, `source_connection_public_id`
and `external_id` on groups and
`source` / `granted_by` on memberships).
Names are not configurable. Spatie's tables stay Spatie's.
`access.migrations.groups` defaults to `true`. Externa 1.x sets it to `false`
and adopts the same shape in its own forward migrations so its released
tables and pivots keep their identities. Follow the [Externa rehearsal](externa-groups-rehearsal.md).
Pre-1.0 products delete their own `create_user_groups_tables` migration.

The package also ships the `principals` table, loaded while
`access.migrations.principals` is `true` (the default):

- `id` (UUID v7, generated by the model), `type`, `user_id` (**restrict on
  delete**: a user with principals cannot be deleted until erasure unlinks
  them), `organisation_id` (no foreign key: the product adds one to its
  organisations table in its own migration, **restrict on delete**, never
  cascade or set null), `owner_principal_id` (**restrict on delete**), `name`,
  `created_by` (null on delete), `expires_at`, `deactivated_at`,
  `deactivation_reason`, `metadata`, and nullable `source`,
  `source_connection_public_id` and `external_id`.
- UNIQUE (`organisation_key`, `user_id`), where `organisation_key` is a stored
  generated column (the organisation id, or `''` at instance level): one
  principal per user and organisation, and one per user at instance level,
  with no NULL hole on any engine.
- UNIQUE (`organisation_key`, `source`, `source_connection_key`,
  `external_id`) for a provisioned principal. Use a registered source name
  with the case-exact external ID. A null UUID maps to the source's default
  connection slot. Erasure clears provenance on subject and owned tombstones.
- products with organisations set `access.principals.organisation_required`
  to `true` **before migrating**: a CHECK (triggers on SQLite) then requires an
  organisation on every principal except the `access.principals.instance_types`
  (lower-case type names, each with a decision note; only allowed together
  with `organisation_required`), which must have neither organisation nor user
  and are singletons per type. The config is read when the migration runs:
  changing it later changes nothing in the database.

SQLite rebuilds a table when a migration alters it (adding the organisation
foreign key, for example) and drops its triggers, which carry the
organisation and instance-group rules there. The provider calls
`Qiick\Access\Laravel\AccessSchema::ensureConstraints()` after every
`migrate` run (`MigrationsEnded`, skipped for `--pretend`), which recreates
them and is a no-op where the rules already exist. A product migration that
alters `principals` or `user_groups` should still call it at its end: when a
later migration of the same batch fails, `MigrationsEnded` never fires. The
rules apply only to tables the package owns (`access.migrations.groups` /
`access.migrations.principals`), and only on the migrated connection.
Connections with a table prefix are not supported.

Pre-1.0 products delete their own `create_principals_table` (or the
`principals` block of a larger migration) and recreate the database.

Products create and deactivate principals through
`Qiick\Access\Contracts\PrincipalDirectoryContract` (bound by the provider), never
by writing rows directly; the `Principal` model is fully guarded.

- `forMember($user, $organisationId)`: the user's principal in an
  organisation (`null`: instance level). Idempotent. A principal deactivated
  as `offboarded` is reactivated; one deactivated for any other reason
  (`admin`, `owner_deactivated`, `expired`) is returned as it is, inactive, so
  an administrator's decision outlives the next login; an `erased` one throws.
  Organisation ids are stored in lower case;
- `createService($type, $organisationId, $name, $owner, $createdBy,
  $metadata)`: a service or agent account. The type must be listed in
  `access.principals.types`; `user` and the instance types have their own
  methods; the owner must be active, in the same organisation, and its chain
  at most eight principals long and acyclic;
- `instance($type, $name)`: the singleton of a declared instance type (only
  with `organisation_required`). It is returned even when deactivated: check
  `isActive()` before use;
- `markErased($principal)`: in the product's soft-delete transaction, call
  this for each principal of type `user` linked to the user. It records an
  `erased` tombstone even for an inactive principal, preserves the original
  deactivation time and keeps the user link so `forMember()` refuses to
  reactivate it after a restore. It deactivates owned principals and emits
  `PrincipalDeactivatedEvent` after commit so listeners can revoke credentials.
  Products with a custom `PrincipalDirectoryContract` implement the same transition;
- `deactivate($principal, DeactivationReasonEnum)`: deactivates the principal,
  unless it already is (an erased tombstone is never rewritten), and every
  active principal it owns, in one transaction. `PrincipalDeactivatedEvent` (with
  the owned ids) is dispatched after the surrounding transaction commits.
  **Revoke their API keys in a listener** (qiick/laravel-api-keys reason
  `owner`);
- `isActive($principalId)`: the use-time check behind a key: not deactivated,
  not expired, a `user` principal still has its user, an instance-level row
  is one the organisation rule allows, and every owner up the chain is active.
  Never cached; it reads one row per owner, so at most eight queries.

The directory reads `access.principals.organisation_required` and
`instance_types` at runtime while the database rule was fixed when the
migration ran: keep them unchanged after migrating, or the database refuses
what the directory allows with a driver error.

### Fleet erasure

The product's erasure job resolves `Qiick\Access\Erasure\AccessEraser` from
the container and calls `erase()` with the subject snapshot. For a full
erasure, call it in the users connection transaction immediately before
hard-deleting the user. Both operations commit together. For offboarding,
pass `organisationId` and keep the user row. Principals and group memberships
are scoped to that organisation, as are Spatie grants when teams are enabled.
Instance-level grants stay in effect during organisation offboarding.

Before erasing the last active super-admin, assign the role to another active
user. Full erasure of a holder uses `ActiveUsersContract` on the users
connection and rolls back if that erasure would leave the instance without
an active super-admin. Pass `$publicIds` from the subject's erasure snapshot
for compatibility with the fleet erasure interface. Access identifies the
subject's principals and their owned accounts through stored links.

Both modes scrub subject principals, unlink their creator and ownership
references, deactivate owned accounts, remove membership and grant rows,
and null `user_group_user.granted_by` where the subject granted another
member's membership (the membership stays).
The principal UUIDs remain as tombstones for audit and credential references.
The result reports counts only. `dryRun: true` previews those counts. After
commit Access drops the subject's process-local permission and super-admin
verdicts and emits `Qiick\Access\Events\SubjectErasedEvent` with the report.
Access evaluates the product's `TwoFactorPolicyContract` on each check. The product
owns any cache its policy maintains, its activity records, and credential
revocation. Keep the users, principals, group tables and Spatie grants on the
default connection for the fleet eraser. Grants issued to other people retain
their operational metadata when the grantor's attribution is cleared. Keep
personal data out of grant metadata.

**The owner ceiling behind a key**: the product's key
authorizer checks the credential's own scopes, then
`Qiick\Access\Principals\PrincipalCeiling::allows($ownerPrincipalId,
$permission)`. It is true only when the principal and every owner up its chain
are active, the nearest `user` principal up that chain (the principal itself
for a membership) is in the same organisation, and that user holds the
permission in that organisation right now (read fresh). An instance
super-admin's ceiling is every permission of the vocabulary (decision
[2026-11-26](decisions/2026-11-26-super-admin-key-ceiling.md)), never the
super-admin Gate bypass. The team context is switched for the check and always restored.
A service or agent with no user owner, and any instance principal, gets
`false`: its powers come from the product's scopes alone.

Instance principals are refused by their type, as listed in
`access.principals.instance_types`. Keep every instance type in that list for
as long as rows of it exist: a type dropped from the config is no longer
recognised, and a row of it that a missing organisation rule let gain an
organisation and an owner would get that owner's ceiling. `isActive()` is
not a permission check: it says whether a principal may act at all, and
only `PrincipalCeiling::allows()` bounds what a key may do, so a key
authorizer calls both.

`access.principals.model` may point at a subclass of
`Qiick\Access\Principals\Principal` for product relations (API keys,
grants).

Prove the schema on the freshly migrated database with
`Qiick\Access\Testing\AssertsPrincipalsSchema`:

```php
$probe = new AssertsPrincipalsSchema(
    DB::connection(),
    fn (): int => User::factory()->create()->id,
    // Products with an organisations table and its foreign key:
    fn (): string => Organisation::factory()->create()->id,
    fn (string $organisationId) => DB::table('organisations')->where('id', $organisationId)->delete(),
);
$probe->assertShape();
$probe->assertConstraints();
```

`assertConstraints()` tries, inside rolled-back transactions, a second
principal for one membership (and one instance-level user when organisations
are optional), deleting a user who still has a principal, deleting an
organisation that still has principals (when the delete closure is given), an
organisation-less principal when organisations are required, and for each
declared instance type a principal with a user and a second principal. It
fails if the database accepts any of them; only integrity refusals count, so
any other database error propagates. Run it on every engine the product
supports, SQLite included.

Extend `Qiick\Access\Groups\UserGroup` for product relationships. It generates
`public_id` as **UUIDv7** and uses it for route identity. Register a subclass
of `Qiick\Access\Groups\UserGroupPolicy` and map the coarse permissions to the
product vocabulary. The [group contract](resource-grants.md#shared-group-and-principal-contract)
describes tenant-scoped lookups and policy restrictions. The membership FK
targets `access.users_table` when set, otherwise the table from
`auth.providers.users.model`, otherwise `users`. The instance super-admin
group uses `is_instance = true` with `organisation_id` NULL; a CHECK forbids
`is_instance = true` together with a non-null `organisation_id`.

Set `user_group_user.starts_at` to schedule access. Use UTC for `starts_at`
and `expires_at` when writing directly to the query builder. Use `now('UTC')` for relative times
and convert an input instant with
`CarbonImmutable::instance($inputDateTime)->utc()` before passing it to
the query builder. The start instant is inclusive and expiry is exclusive.
A null start allows immediate access and a null expiry leaves it open-ended.
Products that own their group tables and use the package group source need
the nullable `starts_at` dateTime column.

#### Identity-provider groups (schema only before 1.0)

The columns for groups and memberships an identity provider manages ship
now so 1.0 freezes them; the sync itself (SCIM 2.0 provisioning, then an
OIDC `groups` claim sync) comes after 1.0. Until then the package reads none
of them, and leaving them null keeps today's behaviour.

- `user_groups.source` (string(96), null = a local group) names the
  provider, for example `scim` or `oidc`.
- `user_groups.source_connection_public_id` identifies the provider
  connection. A null UUID maps to the source's default connection slot.
- `user_groups.external_id` (string, null) is the provider's identifier of
  the group: SCIM's `externalId` ([RFC 7643 §3.1](https://www.rfc-editor.org/rfc/rfc7643#section-3.1)),
  case-exact, so MySQL and MariaDB store it with a NO PAD binary collation
  (`utf8mb4_0900_bin`, `utf8mb4_nopad_bin`): trailing spaces count, as on
  SQLite and PostgreSQL. The active group identity is unique per connection
  and organisation. Its index is (`organisation_key`, `source`,
  `source_connection_key`, `external_id`, `deletion_key`). Set the external
  ID together with a registered `source`.
- `user_group_user.source` (string(96), null = granted locally) marks a
  membership the provider manages, so a sync removes only its own rows.
- `user_group_user.granted_by` (nullable, indexed foreign key to the users
  table, **null on delete**) names the user who granted the membership. The
  membership survives its grantor: erasure of the grantor nulls the column
  (counted as `anonymised` in the `user_group_user` store) and deleting the
  user row does the same.

Products that own their group tables add these nullable columns, the
generated connection key, the unique index and the `granted_by` foreign key.
`AssertsGroupTablesSchema` checks the resulting shape. `access:check`
requires `granted_by` because erasure writes it.

The resolver caches decisions for the request or job (C29). The package
clears these decisions on scope changes, team switches, rollbacks, Spatie
grant events, package group writes, and erasure. After direct SQL, bulk Eloquent
updates or custom grant store writes, call `forget($user)` for each affected
member or `flush()` for a group- or role-wide change. Use a fresh check to
observe membership starts and expiries during long-running jobs.

Under Octane the Gate, the Spatie event
clears and `switchTo()` use the container of the current request, so they
reach the resolver the request reads (#69).

### Batch permission reads

Load the candidate users and select their team before warming the scoped
resolver. Run the existing policies for every candidate.

```php
$resolver = app(EffectivePermissionResolver::class);
$resolver->preload($candidates);
$eligible = $candidates->filter(fn (User $candidate): bool => $this->canBeAssigned($candidate, $project));
```

Batching applies to persisted Eloquent users with integer keys, native Spatie
grant relations and integer role keys, using the package's Eloquent group
source. Other models and group sources use their ordinary resolver path.
Preloaded facts are discarded at the subject's next membership start or
expiry. If a list spans multiple teams, group the checks by team and preload
after each switch. API credential checks continue to use fresh owner permissions.

Group memberships are read from the default database connection. They
count only for a user that is exactly the group member model
(`access.group_member_model`, else `auth.providers.users.model`) and whose
connection name is exactly the default connection's; the member model
itself must use the default connection, or boot fails
(`AccessBootChecks::assertGroupMemberModelOnTheGroupConnection()`), and its
table must be the one `user_group_user.user_id` points at (`access.users_table`,
else the user model's table), or boot fails too. A product that binds its own
`GroupRoleSourceContract` is not checked, and its factory is not built at boot. The package compares the declared
names and never resolves where a connection points. Everything else gets no
group roles: a subclass (a product with single-table inheritance sets
`access.group_member_model` to the subclass it authenticates), a user of
another connection, even to the same database, and a non-Eloquent user such
as `GenericUser`.

Using more than one database is the product's explicit choice, and it keeps
these invariants. The database configuration belongs to the operator and is
trusted: the boot check below guards against configuration mistakes, not
against an attacker, who could change the configuration or run code anyway.

- A connection is known by its key. Eloquent stamps the connection's
  reported name on the models it loads, and boot fails when a connection in
  `database.connections` sets a `name` other than its key, at the top
  level, in a URL's query (`?name=`) or in a read, write or direct variant.
  This includes `name` options in the URL query (`?write[name]=`). A
  `name` nested anywhere outside the read, write and direct variants, and a
  dot in a connection key, fail boot too: Laravel resolves a dotted name
  inside another connection's config, and parses a `url` it finds there,
  so every `url` at any depth is read as well. A
  connection registered at runtime (`config()->set()`,
  `DB::connectUsing()`) never reuses another connection's name. The package
  does not enforce this one: such a registration is the application's own
  code, and whoever can run it has already run code in the application.
- The default connection is one dataset: its read replicas, writers and
  direct (pooled) endpoints hold the same data, and it is never repointed at
  another database while the process runs. A product that switches tenants
  gives each tenant database its own connection name, keeps the group
  tables and the member model on the default connection, and discards
  actors, relations and cached authorization decisions loaded before a
  switch.
- Group role ids are looked up through Spatie's role model, so that model
  uses the default connection too.

A group name is unique within its organisation, and among the groups without
an organisation (instance groups and the legacy unscoped ones): two
organisations can both have an active "Editors" group. The migration indexes
(`organisation_key`, `name`, `deletion_key`). `organisation_key` stores the
organisation id or `''` at the installation boundary. `deletion_key` stores
`''` for active groups and the public ID for trashed groups, which frees the
name for reuse after soft deletion. The group schema assertion rejects a
remaining global name constraint. Externa rehearses its removal on the
forward schema and keeps it temporarily during the 1.x rollback window.

Assert the group schema with `Qiick\Access\Testing\AssertsGroupTablesSchema`
(fleet conformance C75). When Spatie teams are on, set
`permission.column_names.team_foreign_key` to `organisation_id` and use uuid
team columns; products assert that with
`Qiick\Access\Testing\AssertsSpatieTeamSchema` — run the uuid check on
PostgreSQL. Spatie's stock migration creates them as bigint. In a new
application, change them to `uuid` in the published migration.

#### Convert integer team columns

`access:check` refuses an integer team column next to UUID organisations:
PostgreSQL cannot compare them, and MySQL reads a UUID as its leading digits.
Convert a database that already has teams with one migration of your own. It
needs a table that maps each integer team id to the organisation's UUID, the
value `user_groups.organisation_id` holds:

```php
public function up(): void
{
    // organisations.id is the integer team, organisations.public_id its UUID.
    AccessSchema::convertTeamKeysToUuid('organisations', uuidColumn: 'public_id', idColumn: 'id');
}
```

Back up the database, put the application in maintenance mode and stop the
workers first. Deploy the code that passes the UUID to
`TeamContextContract::switchTo()` in the same release. The call keeps every
role and assignment. It fails before the first change when a team has no
organisation with a UUID of its own. MySQL commits each table change, so run
the migration again after an interruption. Drop a foreign key on a team column
before the call and add it back to the UUID column after it. There is no
automatic way back: restore the backup.

Assert the product-owned columns on Spatie's `roles` table with
`Qiick\Access\Testing\AssertsRolesSchema`: `public_id` not null with a
unique index everywhere, and, where the product has them, `is_system` and
`is_assignable` not null defaulting to `false` and `true`, `description` and
`metadata` nullable. Its probe insert sets only `name`, `guard_name` and
`public_id`, so any other column the product adds to `roles` must be nullable
or have a default; Spatie's own team column (`organisation_id`, null for a
global role) already is.

Supply `public_id` for bulk inserts and when creating roles with the resource
grants feature disabled after migrating its schema. The resource grant provider
generates the UUID on Eloquent creation while the feature is enabled.

`EffectivePermissionResolver` applies group role ids from instance groups,
legacy unscoped groups, and organisation groups matching the current
`TeamContextContract`. Super-admin via groups counts **only** `is_instance` groups
(C30). Under teams, only the **global** super-admin role (no
`organisation_id` on the role) counts, whatever team the assignment was made
in; a team-local role with the reserved name never mints an instance
super-admin, and the package refuses to save one. Group memberships count
only for models on the table and connection of `access.group_member_model`
(default `auth.providers.users.model`), so another guard's principal with the
same id, a subclass with its own table included, inherits no group roles. With
teams, bind `TeamContextContract` to `SpatieTeamContext` through the container
(`singleton(TeamContextContract::class, SpatieTeamContext::class)`): that binding wires
the resolver flush its constructor requires. Boot and `access:check` refuse
`permission.teams` with the default `NoTeamContext`. `isDirectSuperAdmin()` is the same filter-off check for a **direct**
role only — products use it with `TwoFactorPolicyContract::hasUsableFactor()` for
break-glass; the OIDC break-glass seam stays outside this package.

Product policies must use `EffectivePermissionResolver::isActorSuperAdmin($actor)`
when granting super-admin authority, including in a policy's `before()` method.
It uses the same actor resolution as `Gate::before` and returns `false` for API
keys, OAuth grants and public API actors, even when their acting user has the
role. `SuperAdminGuard::isProtectedFrom($actor, $target)` protects targets
with effective or scheduled instance super-admin grants. Writes through
`ExclusiveSuperAdmin::write()` require super-admin management authority to
add or change a scheduled super-admin grant. Pass the acting user; `null` is
for system writes and has that authority only while nobody acts. The write rolls back if
super-admin would coexist with another effective or scheduled role. Use
`isSuperAdmin($target)` in domain services that need effective membership.

Exercise each super-admin policy exception with the same user in a web session
and behind a scoped API credential. Use `Gate::forUser($actor)->allows($ability,
$subject)` with the real policy subject and bind the verified API actor before
the API check. Give the credential the ordinary scopes it needs to reach the
policy so the test exercises the exception itself.

Register `EnsureTwoFactorIsEnabledMiddleware` on the web stack; exempt routes live in
`access.two_factor.exempt_route_names`. Bind `ActiveUsersContract` and use
`SuperAdminGuard` for super-admin grant/revoke and last-admin protection.
Demotion (or soft-delete / expiry) paths that bypass
`SuperAdminGuard::wouldLeaveNoActiveSuperAdmin` stay a product adoption
checklist item — the package cannot see those call sites.
Products must set `permission.register_permission_check_method` to `false` and
`permission.events_enabled` to `true` before boot; the provider fails closed
otherwise. Bind `RoleCatalogContract`, `TwoFactorPolicyContract`,
`TwoFactorResponderContract` and `AuthorizationResponderContract` or boot fails.

## Permission middleware and FormRequest trait

The package does not register a middleware alias (it would collide with the
product's own). Register it in `bootstrap/app.php`:

```php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->alias([
        'permission' => \Qiick\Access\Http\Middleware\EnsureUserHasPermissionMiddleware::class,
    ]);
})
```

and gate route groups with `permission:<PermissionEnum value>`.
`permission:a,b` requires **all** listed permissions; a route with none
throws. Spatie's `a|b` and wildcard syntaxes are not supported: names match
exactly, so they deny. In a FormRequest, `use AuthorizesWithPermissionTrait;` and
call `$this->authorizePermission(PermissionEnum::X->value)` from
`authorize()`. Denials use the product `AuthorizationResponderContract` body in both.

A web actor passes with the permission from the resolver, super-admin
included, only when the request's guard is in `access.web_guards` (default
`web`) and its user is the bound `AccessContext` user, if one is bound. An API
actor passes only when the credential's scopes allow the permission **and** its
owner ceiling covers it (`isWithinOwnerCeiling()`, read fresh): the owner's
assigned permissions, or the vocabulary for an instance super-admin owner.
Never the Gate bypass, and never permissions only attached to the
super-admin role row. The
scope half is the product's (or `qiick/laravel-api-keys`'s)
`ApiActorScopeCheckContract` binding; with none bound, every API actor is denied.

**Classify every guard.** In `config/access.php`, put every guard in
`auth.guards` into the `web_guards` or `api_guards` array. The package checks
the classification at boot.

- With `'sanctum'` in `api_guards`, every request through `auth:sanctum` is an
  API actor, including a first-party SPA's cookie-authenticated requests.
  Put first-party SPA routes behind `auth:web` so they stay web sessions.
- Add a product's own session guards to `web_guards`, which defaults to `['web']`.

At runtime the rule holds for guards added after boot too:
on HTTP, any default guard outside `access.web_guards` resolves as an API
actor, so it never gets the super-admin pass.

## Conformance helpers (tests only)

`Qiick\Access\Testing\ProbeAbility::register($this->app)` defines the
super-admin probe ability (always `false`) and returns its name. A super-admin web session
passes it; the same user behind a key, an OAuth grant or the public door must
not. Call `ProbeAbility::enable()` in the test suite first: registering throws
outside a unit-test run and without that explicit opt-in, so `APP_ENV=testing`
alone never activates it.

`Qiick\Access\Testing\DirectPermissionCheckScanner` is the static check:

```php
$violations = (new DirectPermissionCheckScanner(PermissionEnum::class))
    ->scan(base_path(), ['app', 'routes'], base_path('qiick-standards.json'));

expect($violations)->toBe([]);
```

It fails on any Gate ability call (`can`, `cannot`, `cant`, `canAny`,
`allows`, `denies`, `authorize`, `inspect`) with a permission inside a Policy,
on one whose ability it cannot read statically, and on dynamically named calls
in Policies, and on any static `Gate::` method outside the known Gate API (a
macro). It also flags role-only `isSuperAdmin()` and `isDirectSuperAdmin()`
calls in Policies. For `hasRole()` and related methods, `roles->contains()`
and the `role()` scope, it recognises the role name from `RoleCatalogContract`
case-insensitively, including pipe lists with spaces, as well as catalog
lookups and enum cases such as `SuperAdmin` or `SUPER_ADMIN`. Callable
references to role predicates fail because the scanner cannot read the role
arguments at the call site. Class attributes count as part of their class,
and trait aliases of a watched method (`use T { hasPermission as checkPermission; }`)
count as that method. Outside Policies and the Inertia share (`share()` of
`App\Http\Middleware\HandleInertiaRequests`, or the class passed as the
scanner's third argument), each direct `hasPermission()`,
`hasAssignedPermission()` or `isWithinOwnerCeiling()` site must be listed:

```json
"access": {
  "direct_checks": [
    { "site": "App\\Ai\\Agents\\AppAssistant::tools", "reason": "tool inventory before a model exists",
      "decision": "knowledge/...", "review_by": "2027-03-01" }
  ]
}
```

A site is `Class::method` (closures and anonymous classes count as their
enclosing method), or the file path for code outside classes. Entries need a
reason, a decision and a `review_by` date that has not passed, and an entry
whose site has no check left fails, so the list only shrinks.

Known limits: a method name built at runtime from pieces (`'has'.'Permission'`)
or read from configuration (`$resolver->{config('...')}(...)`) is not seen
outside Policies; inside a Policy any dynamically named call fails. A watched
name counts as a callable string only when assigned to a variable, used as a
braced method name or passed after an object (`[$object, 'name']`), so data
strings such as `return 'can';` are not flagged.

`SuperAdminGuard` last-admin protection relies on `SELECT … FOR UPDATE`.
SQLite does not honour those locks; production deployments must use MySQL,
MariaDB or PostgreSQL.

SQLite before 3.46 (Debian bookworm ships 3.40) stops parsing at a fixed
depth with `parser stack overflow`. The package keeps its perimeter SQL
shallow, and CI checks `constraintFor()` on SQLite 3.40 inside host `whereIn`
subqueries: six levels for a role-based perimeter, five for one with
attribute terms and two for a role-bound credential child, whose parent
perimeter stays nested inside it.
Those are the supported depths there; a product that nests two perimeters
inside each other counts each one. Keep product queries that wrap
`constraintFor()` shallow: prefer one `whereIn` over a chain of `whereExists`
and grouped `orWhere`, and check a deep query on SQLite 3.40 or 3.45.

Feature PRs fill the package surface; this page tracks the product-side steps.
