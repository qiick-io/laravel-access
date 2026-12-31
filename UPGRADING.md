# Upgrading

The first 1.0 release candidate froze the public API and the published
package migrations. The notes below cover release candidates and the earlier
betas.

## Deprecation policy

See [docs/public-api.md](docs/public-api.md#deprecation-policy).

## From 1.0.0-rc.14 to 1.0.0-rc.15

```bash
composer require qiick/laravel-access:1.0.0-rc.15
php artisan access:check
```

This update uses the existing schema, configuration and routes.

- **Factor recovery.** `confirmFactorRecovery()` now counts a wrong code on the
  account's recovery-code authenticator and returns `429` with
  `step_up_verify_authenticator_locked` once 100 failures are stored, as
  `verify()` does. A correct code clears that counter. Inside the
  `consumeFactorRecovery()` mutation, revoke the person's own API keys and
  OAuth grants and end their other sessions; organisation, service and agent
  credentials stay valid. See [Step-up](docs/step-up.md).
- **Instance super-admin bootstrap.** With resource grants enabled,
  `BootstrapInstanceSuperAdminAction` now refuses to reuse an instance group
  that has resource grant rows, advances the member's `instance-member` epoch
  and calls `ResourceGrantGovernanceContract::record()` with the new operation
  `instance-super-admin-bootstrap` (null before, group snapshot after). Make the
  product's `record()` accept that operation. See
  [First instance super-admin](docs/public-api.md#first-instance-super-admin).

## From 1.0.0-rc.13 to 1.0.0-rc.14

```bash
composer require qiick/laravel-access:1.0.0-rc.14
php artisan access:check
```

This update includes the fix for GHSA-5gcw-2cqh-mxcp and uses the existing
schema, configuration and routes.

- **Record IDs.** Resolve `Qiick\Access\RecordIdParserService` or validate with
  `Qiick\Access\Rules\RecordIdRule::integer()` and `uuid()` in FormRequests.
  Integer IDs are a positive `int` or a digit string without sign, padding or
  leading zero within PHP's `int` range. UUIDs are the canonical lowercase form.
  Refuse booleans, floats (including `1.0`), keyed arrays, null and empty
  values. List endpoints need a `list` rule on the parent field and the record
  ID rule on each entry. Read parsed IDs from the parser after validation and
  pass those values to authorization and writes, not raw request input. See
  [Record IDs](README.md#record-ids).
- **Group assignments.** `WriteResourceGroupAction::syncMembershipAndRoles()`
  validates member keys strictly. Pass the persisted keys as stored, for
  example the `int` key of the loaded user; a key that does not match exactly
  one user throws a `LogicException`. The product delegation hook receives the
  new role set for each new member of a combined sync.
- **Factor recovery.** A rejected code in `confirmFactorRecovery()` counts
  toward the step-up session failure limit. At the limit the response is 401
  with `step_up_session_terminated` and the browser session ends, as in
  `verify()`.

## From 1.0.0-rc.12 to 1.0.0-rc.13

```bash
composer require qiick/laravel-access:1.0.0-rc.13
php artisan access:check
```

This update uses the existing schema, configuration and routes. Products
only need to change tests that access the internal step-up store, state or
session services. Resolve [`Testing\StepUpFixtureService`](docs/public-api.md#step-up-test-fixtures)
from the container in a Laravel test with the step-up state migration applied.

- Use `seedAuthenticatorFailures()` and `authenticatorFailures()` to set and
  read a counter for an account's login identifier and individual factor.
  Use `Password` and `Totp` separately for a combined step-up and pass the
  credential ID for passkey-specific counters.
- Use `seedConfirmation()` with the account's login identifier, browser
  session ID, product-resolved action and current factors. It returns a proof
  for a single-use action and `null` for reusable confirmation.
- Use `hasRecentConfirmation()` and `isSessionTerminated()` to inspect the
  stored confirmation and invalidation marker after session revocation.

## From 1.0.0-rc.11 to 1.0.0-rc.12

```bash
composer require qiick/laravel-access:1.0.0-rc.12
php artisan access:check
```

The update uses the existing schema, configuration and routes. Products need
no integration changes unless they adopt the first-admin bootstrap API.

- **Installers.** Resolve `Qiick\Access\Groups\BootstrapInstanceSuperAdminAction`
  from the container and call `execute($user)` for the persisted active user
  before signing them in. Keep the product's one-time setup claim verification
  or use an operator-controlled installer. Seed the reserved global role for
  the user's guard first. The action claims bootstrap and writes the group
  assignment atomically. If a surrounding setup transaction receives SQLSTATE
  `40001`, retry that whole transaction. Continue to use the normal authorization
  and step-up flow for subsequent changes.
- **Audit.** Listen for `Qiick\Access\Events\InstanceSuperAdminBootstrappedEvent`
  if the product records the grant. It fires after the outer transaction
  commits and carries the `groupPublicId` and nullable `userPublicId`.

See the [bootstrap contract](docs/public-api.md#first-instance-super-admin)
for group eligibility and refusal conditions.

## From 1.0.0-rc.10 to 1.0.0-rc.11

```bash
composer require qiick/laravel-access:1.0.0-rc.11
php artisan access:check
```

This update uses the existing schema, configuration and package routes.
Products that use package internals can move those integrations to the public API.

- **Authority writes.** Use `AccessAuthorityLockService::assertCommittedIsolation()`
  before the transaction and `AccessAuthorityLockService::acquire()` as its
  first operation. Retry the entire transaction on SQLSTATE `40001`.
- **Group assignments.** Use `WriteResourceGroupAction::syncMembershipAndRoles()`
  when replacing memberships and roles together. It preserves the windows of
  retained memberships. Use `UserGroup::members()` for team-aware membership reads.
- **Product-owned migrations.** Use `AccessSchema::usersTable()` for foreign
  keys from new migrations. If the product owns the principals migration,
  call `UserDeletionProtectionService::register()` from its provider's `boot()`.
- **Resource grants.** Resolve `ResourceGrantInventoryService` from the
  container and use `forEffectiveActor()` for display. Keep the perimeter
  evaluator for authorization. Products reconciling stored constraints can
  use `ResourceGrantIntegrityService::matchesStoredTerms()`.
- **Step-up.** When revoking database-backed browser sessions, call
  `StepUpService::lockAccountState()` in the same default-connection transaction
  before locking or deleting session rows. To opt in to factor replacement,
  implement `StepUpFactorRecoveryContract` on the existing step-up adapter and
  use `confirmFactorRecovery()` and `consumeFactorRecovery()`.

See the [public API](docs/public-api.md) for signatures and integration requirements.

## From 1.0.0-rc.9 to 1.0.0-rc.10

1. Set `permission.teams` to a boolean in `config/permission.php` before
   updating. For an environment setting, use `true` or `false`. Clear any
   cached configuration with `php artisan config:clear`.
2. Update the package and run the deployment check. This update uses the
   existing schema.

   ```bash
   composer require qiick/laravel-access:1.0.0-rc.10
   php artisan access:check
   ```

3. If `access:check` warns about `ActiveUsersContract`, bind it to the product's
   active account query. The warning leaves the exit code unchanged.
4. Bind the four authorization, role catalogue and two-factor fakes from
   `Qiick\Access\Testing` in test code only. A Laravel application throws
   `LogicException` when it builds them outside a unit-test run.
5. If you use step-up, call `StepUpService::resetAuthenticator()` after full
   sign-in with the same factor or after verified recovery. For a passkey,
   pass its credential ID. See [the step-up guide](docs/step-up.md#failure-limit-of-an-authenticator)
   for resetting the counter and rebinding an authenticator.
6. Rebuild the configuration cache and restart long-lived workers.

These behaviours changed too:

- **Step-up.** The verify endpoint returns `429` above 60 submissions per
  account per minute. Requests without a live attempt avoid locking the
  account state. After a rate limit is reached, later requests avoid cache
  writes until it resets.
- **Resource grants.** Relation-backed ordinal constraints require at least
  one related row and apply the bound to every related value in the resource's
  boundary. Review registrations that use relation-backed bounds and check
  deeply nested host queries on older SQLite versions.
- **Erasure.** The eraser uses stored account and ownership links. A repeat run
  may report fewer retained principal IDs after their account links have been
  cleared.
- **Documentation.** The README now links to the configuration options,
  supported releases, security policy and upgrade guide.

## From 1.0.0-rc.8 to 1.0.0-rc.9

```bash
composer require qiick/laravel-access:1.0.0-rc.9
php artisan access:check
```

This update includes the fix for GHSA-cp83-pm58-gq9c and uses the existing
schema. No configuration key was added or removed.

1. Pass the acting user to `ExclusiveSuperAdmin::write()` wherever a person
   asked for the write. Include async jobs dispatched from a web session, users
   signed in on a guard other than the default, and routes without auth
   middleware. Pass `null` only for system writes: console commands, the
   first-run setup and a sign-in before the user is logged in keep working. If
   someone acts and the actor is `null`, a write that needs authority to manage
   super-admins throws `ExclusiveSuperAdminException`.
2. In tests, create super-admins before `actingAs()`.
3. Resolve `PerimeterEvaluatorService`, `WriteResourceGrantAction`,
   `SyncResourceRolesAction`, `ResourceGrantContainmentService`,
   `WriteResourceGroupAction`, `StepUpService` and `StepUpProtectionService`
   from the container instead of calling `new`. Their constructors are now
   `@internal`. One parameter name stays supported:
   `app()->makeWith(PerimeterEvaluatorService::class, ['registry' => $registry])`.
4. Restart long-lived workers and rebuild the configuration cache.

These behaviours changed too:

- **Password policy.** Invisible characters, such as zero-width spaces, stay
  allowed but no longer count towards the minimum length. Random digits that
  only contain the look-alikes of a short name are accepted. The rule applies
  to new passwords, so existing accounts can still sign in.
- **Resource grant constraints.** A constraint with a `value` must name its
  `operator`, and next to `version` it may hold no other key. Correct code that
  sends an empty `values` list with the `value`.
- **Publishing.** `php artisan vendor:publish --all` no longer publishes the
  package's copy of Spatie's permission migration. Use
  `--tag=access-permission-migrations`.
- **Step-up responses.** `StepUpResponseData`, which `StepUpService::begin()`
  and `verify()` return, is now public API: read its `status` and `body`.

## From 1.0.0-rc.7 to 1.0.0-rc.8

Do steps 1 and 2 first: the application does not boot with the new version
until they are right.

1. With `permission.teams` on, bind the team context in a service provider.
   The default `NoTeamContext` is refused:

   ```php
   $this->app->singleton(TeamContextContract::class, SpatieTeamContext::class);
   ```

2. Replace a bare `*` in `access.two_factor.exempt_route_names` with the names
   of the routes that must stay open.
3. Update the package and run the migrations:

   ```bash
   composer require qiick/laravel-access:1.0.0-rc.8
   php artisan migrate
   php artisan access:check
   ```

   One new group migration checks that Spatie's roles table exists. It changes
   no schema, so an existing installation only records it. For a new
   installation, publish Spatie's migration with
   `php artisan vendor:publish --tag=access-permission-migrations`.
4. If `access:check` reports an integer team column next to UUID organisations,
   convert it with `AccessSchema::convertTeamKeysToUuid()` from a migration of
   your own. Take a backup and use maintenance mode. See
   [Convert integer team columns](docs/adoption.md#convert-integer-team-columns).
5. Restart long-lived workers and rebuild the configuration cache.

No configuration key was added or removed. These behaviours changed:

- **Password policy.** A password that is only whitespace, the account's own
  email address, or a repeated context-specific word is refused, also with
  digits or symbols added to the address or word. Update test fixtures and
  seeders that validate such a password.
- **Owner ceilings.** With teams on, `PrincipalCeiling::allows()` returns false
  when the team context cannot reach the principal's organisation. A
  `TeamContextContract` of your own must also set Spatie's team id.
- **Queued jobs.** A job dispatched by an API actor that only its guard
  identifies now runs with that actor's limits. Check jobs that relied on
  running unattended.
- **Grant retention.** `access.resource_grants.prune_days` above 36500 counts
  as 36500.
- **Erasure.** `AccessEraser::erase()` throws a `DeadlockException` on a deadlock
  or serialization failure, so `DB::transaction($callback, $attempts)` retries.
  Other database errors stay a `RuntimeException`, and the message now ends with
  the SQLSTATE. Do not match on the message text.

## From 1.0.0-rc.6 to 1.0.0-rc.7

```bash
composer require qiick/laravel-access:1.0.0-rc.7
```

This update includes the fix for GHSA-8x9w-22g5-6xwx and uses the existing
schema.

1. Bind `ActiveUsersContract` to an Eloquent query that selects the accounts
   eligible for authorization. Products without the binding must still apply
   their own activity rule. Activity is cached per request or job. If activity
   changes through raw or bulk writes inside the same scope, call
   `EffectivePermissionResolver::forget($user)` for that account or `flush()`
   for a bulk change. Keep API owner-ceiling checks fresh.
2. Bind authenticated browser users with `AccessContext::enter()` before
   calling role or group write actions. For unattended or credential-driven
   removal in an organisation group, pass `isProvisioning: true` from trusted
   code and explicitly authorize `provision-group-member-removal`,
   `provision-group-delete` or `provision-group-force-delete` in
   `ResourceGrantGovernanceContract::authorize()`. Bind the verified credential
   UUID for an API actor and check its live scopes and owner permissions in
   governance. Instance-group writes still require a human super-admin.
3. Check `access.step_up.oidc_mfa_acr` before deployment. An empty map is valid.
   Each configured issuer URL needs a non-empty list of non-empty assurance
   strings. Retain the old app keys in `APP_PREVIOUS_KEYS` during rotation so
   the application can find existing step-up state and recognize live TOTP
   replay claims. Restart workers with the same key configuration.
4. Clear and rebuild the configuration cache as part of deployment, then run
   `php artisan access:check`.

## From 1.0.0-rc.5 to 1.0.0-rc.6

```bash
composer require qiick/laravel-access:1.0.0-rc.6
php artisan access:check
```

Existing resolver and policy calls are unchanged. A product that never
preloads keeps the same per-user resolution path.

For lists that check permissions on multiple users in one team, call
`EffectivePermissionResolver::preload($users)` once after selecting the team
and before those existing calls. Preload is opt-in and uses the current
schema. It warms the request-scoped resolver for persisted Eloquent users
with integer keys, native Spatie grant relations and the package Eloquent
group source. Other models, custom grant sources and non-integer keys keep
the ordinary single-subject path. See the
[integration guide](docs/adoption.md#batch-permission-reads).

The resolver now observes erasure inside the surrounding transaction as soon
as it is applied. A rollback clears any verdicts read in that transaction.
Package group writes, Spatie grant events and erasure also invalidate
preloaded facts.

## From 1.0.0-rc.4 to 1.0.0-rc.5

```bash
composer require qiick/laravel-access:1.0.0-rc.5
php artisan access:check
```

### Password sign-in Timebox

Wrap custom Fortify password authenticators in `PasswordSignInTimeboxService`
when upgrading from RC.4 or earlier. Replace hardcoded Timebox durations in
those callbacks and set `auth.timebox_duration` to an integer between `500_000`
and `5_000_000` microseconds. The Laravel session guard, Fortify and password
brokers can also read this setting directly.
See the [integration guide](docs/adoption.md#password-sign-in) for the wrapper
and deployment sizing. The upgrade requires no schema migration, password
reset or change to stored hashes.

## From 1.0.0-rc.3 to 1.0.0-rc.4

```bash
composer require qiick/laravel-access:1.0.0-rc.4
php artisan access:check
```

This upgrade requires no migration or configuration changes. Local and linked
accounts with an enrolled passkey can use a saved recovery code once to confirm
replacement enrollment, even when TOTP is confirmed and the linked provider
cannot supply strong assurance. The proof is valid only for the specific
replacement enrollment. Impersonated sessions cannot use this flow
([#174](https://github.com/qiick-io/laravel-access/pull/174)).

Products that copied the RC.3 eligibility check should remove the confirmed-TOTP
exclusion from lost-passkey recovery. See the [integration guide](docs/step-up.md#product-binding).

The package's CI pulls its Docker Hub database and PHP images through
`mirror.gcr.io` to avoid anonymous-pull rate limits. Runners that reuse those
image references need access to the mirror. Image tags and pinned digests
carry forward, and the shared REUSE workflow uses the corresponding mirror
update ([#173](https://github.com/qiick-io/laravel-access/pull/173)).

## From 1.0.0-rc.2 to 1.0.0-rc.3

```bash
composer require qiick/laravel-access:1.0.0-rc.3
php artisan access:check
```

RC.3 uses the RC.2 schema. For products with step-up enabled, review the
linked-provider requirements in [#169](https://github.com/qiick-io/laravel-access/pull/169).

Every `StrongOrPasswordOnly` action now requires strong assurance for
linked-provider confirmation. This includes local password changes, email
changes and account deletion, for both SSO-only accounts and linked accounts
with a local password. Configure the provider to return a validated `amr`
containing `mfa` or `hwk`, or configure its exact MFA `acr` values under its
issuer URL in `access.step_up.oidc_mfa_acr`. Recheck the flow for each issuer
before deploying the upgrade.

The package applies the policy when issuing and consuming proofs. Users with
an outstanding password-level provider proof from RC.2 for one of these
actions must confirm again using an eligible method. A usable local password
still qualifies for a single-use proof on accounts with neither an enrolled
passkey nor confirmed TOTP. On an eligible linked account, a saved recovery
code still works once to enroll a replacement for a lost passkey.

## From 1.0.0-rc.1 to 1.0.0-rc.2

```bash
composer require qiick/laravel-access:1.0.0-rc.2
php artisan access:check
```

### Opt in to step-up identity confirmation

Existing applications can take this update without adopting step-up. When
a product opts in, run the additive migration and bind its existing
authenticator and audit services as described in [the integration
guide](docs/step-up.md). Set the session guard and keep
`auth.password_timeout` at 300 seconds or less in place of Laravel’s
legacy three-hour default. Set `access.step_up.oidc_clock_skew` if the
linked provider needs a different clock tolerance.

Keep Fortify’s legacy route names, confirmation redirects and browser
`423` response. A session with a legacy timestamp will receive a new
confirmation prompt on its first protected request. Users with enrolled
passkeys or confirmed authenticator codes need an eligible strong method
for protected account changes. Accounts with a linked identity provider can
confirm by signing in again at the provider. For strong provider confirmation,
the validated `amr` must contain `mfa` or `hwk`, or the validated `acr` must
match an MFA level configured for that issuer in `access.step_up.oidc_mfa_acr`.
A recovery code for a lost passkey authorizes only replacement enrollment.

## 1.0.0-rc.1

### Shared password policy and Argon2id

The package now registers the fleet password rule and hashes with Argon2id.

**Deploy in two releases**, so no sign-in ever rewrites an Argon2id hash as
bcrypt or fails to read one:

1. **Preparation release**, on the current package version: set
   `hashing.bcrypt.verify` to `false` (Laravel's bcrypt driver then also
   verifies Argon2id) and `hashing.rehash_on_login` to `false` (an old process
   never rehashes a new hash back to bcrypt at sign-in). A product without
   its own `config/hashing.php` (Externa 1.x has none) adds one, or sets both
   values from its own provider, for this release. Rebuild and verify the
   config cache before any worker starts or traffic is served, deploy, then
   restart every web and queue process (`php artisan queue:restart`,
   `octane:reload`, `horizon:terminate`).
2. **Adoption release**, with this package version: remove both overrides
   (the package sets the driver; rehash on sign-in must be on again). Deploy
   only after every process older than the preparation release is drained,
   and restart web and queue processes again.

**Pause password writes while old and new processes overlap.** The guarantee
covers ordinary sign-in only: a preparation process reads both hashes and
rehashes nothing. A password write on a preparation process (reset, change,
admin edit, a forced rehash through `logoutOtherDevices()`) stores bcrypt,
with its 72-byte limit, and the adoption release then refuses a long one.
So pause those writes for as long as preparation and adoption processes run
side by side: during a rolling adoption deploy until every preparation
process is drained, and for the whole of a rollback. Alternatively, drain
every preparation process before any adoption process serves traffic.

To roll back, go to the preparation release, never further; each account
written during the rollback moves back to Argon2id at its next sign-in after
the adoption release is restored. A rollback past the preparation release
would reject or downgrade every hash written after the adoption.

**Legacy passwords of 72 bytes or more.** A bcrypt hash is accepted only for
a submitted password of fewer than 72 bytes with no NUL byte. bcrypt hashed
only the first 72 bytes, so a match on 72 bytes or more cannot prove the
original had nothing after them, and rehashing it would replace the user's
real password with that prefix. A user whose old password is 72 bytes or
longer can no longer sign in with it and resets it through the normal
password-reset flow; keep that flow reachable without signing in (and
without a verified email gate in front of it).

**In each product:**

1. Delete its own password rules, blocklist and `PwnedPasswordVerifierService`
   (or the `UncompromisedVerifier` binding), and its 72-byte rule: Argon2id has
   no byte limit.
2. Accept the package `Password::defaults()`, or, when it has administrator
   settings, register it again with
   `PasswordPolicyService::rule($policy, $isBreachCheckEnabled, $isMfaRequired)`
   (see the README). Settings that stored composition flags drop them. A
   `medium` or `weak` policy needs the password sign-in path itself to
   challenge a second factor for every account; a product that cannot
   guarantee that uses `strong`, and a product that later allows
   password-only sign-in asks users with a shorter password to change it
   first.
3. Route every password writer through validation and an explicit hash:
   - registration, invitation acceptance and first-run setup;
   - password reset (Fortify `ResetUserPassword`);
   - the user's own password change (Fortify `UpdateUserPassword`);
   - administrator create and edit of users, including API and MCP tools;
   - seeders, the initial super-admin and any provisioning or import
     (`PasswordPolicyService::validatedHash()`, never the raw config value);
   - console commands that set a password.
   Form requests and Fortify actions use `Password::defaults()`; anything
   else calls `validatedHash()`. Never assign a value that came from outside
   to a `hashed` cast without one of the two: the cast stores a hash-shaped
   string as it is.
   The password owner reaches the context-specific check explicitly wherever
   it is not the signed-in user: the reset action validates with
   `PasswordPolicyService::forAccount($user)` (the user the broker resolved),
   admin create and edit with `forAccount($target)` or the new user's
   attributes, and writers outside a form call
   `validatedHash($password, $owner)`.
4. Show `PasswordPolicyService::guidance()` under new-password fields.
   Set `access.passwords.context_words` to the product's own names and role
   words, and pass an app name that administrators can change as the fourth
   argument of `PasswordPolicyService::rule()`. Remove any product-owned
   context-word rule.
5. Remove any `hashing.driver`, `HASH_DRIVER` or `hashing.verify` override in
   the adoption release. Test fixtures that store a literal bcrypt hash
   through the `hashed` cast use `Hash::make()` instead.
6. Run `php artisan access:check` on every host: it fails if PHP lacks
   Argon2id, if another hasher is effective or if the costs are too low.

Nothing is migrated: bcrypt hashes of passwords under 72 bytes keep
verifying and move to Argon2id at each user's next successful sign-in.

**Externa 1.x adoption notes.** Externa is the one product with real users.

- Use the `strong` policy. Its project "two-factor required" setting is not
  a valid `$isMfaRequired`: Fortify's password login challenges only a
  confirmed TOTP, and the middleware accepts an enrolled passkey, so a user
  with a passkey and no TOTP signs in with the password alone. `medium` or
  `weak` become possible only once password sign-in challenges TOTP or a
  passkey for every account; passkey enrolment alone is not enough.
- Its released default policy (`weak`, 6 characters) goes away; existing
  short passwords keep working until changed, since the rule applies to new
  passwords only.
- Add an app-owned `config/hashing.php` (or provider overrides) for the
  preparation release, as above.
- Route the super-admin seeder through `validatedHash()`, and keep the
  password-reset route reachable for users whose legacy password is 72 bytes
  or longer.
- Wire the breach-check toggle to a setting of its own; version 1.5 has none.

The package now needs Laravel 12.6 or later on the 12 line
(`Password::appliedRules()`).

### Narrower resource read relations

Products with a perimeter view spanning several record types can register
dedicated branch views in `ResourceTypeData::candidateTables` and pass the
registered candidate name as the second argument to `constraintFor()`.
Run `php artisan access:check` after deploying those views to verify the
projected columns on the writer. Existing resource registrations and
stored grants continue to work with the same authorization rules (#141).
See the [candidate relation contract](docs/resource-grants.md#query-and-field-apis).

### Event payloads and resource grants

- `PrincipalCreatedEvent::principal` and `PrincipalDeactivatedEvent::principal`
  now hold `Data\PrincipalData`. Use `principal->publicId` for the principal
  UUID (formerly `principal->id`), `principal->kind` for `type`, and
  camel-case names for the other snapshot fields. The directory still
  returns the Eloquent model to callers. Listeners that need a product
  relation can query their configured principal model by the public UUID.
  Update listener tests and any code constructing these events directly.
- `SuperAdminBypassWithheldEvent::userPublicId` replaces `user`. Resolve the
  product's user by its public UUID when present. A null UUID still reports
  the withheld bypass.
- When upgrading Access, change the third parameter of product implementations
  of `ResourceRoleDelegationContract::assertPrincipalActivation()` to
  `?string $principalPublicId`. It is `null` on first creation and the existing
  principal's public UUID on reactivation. Checks that only distinguish these
  cases can keep the null check. An adapter that must support both pre-release
  versions during rollout can accept `Principal|string|null` temporarily.
- Use the public operators `equals`, `prefix` and `at_most` and the
  trace-only grant provenance options described in
  [Public API](docs/public-api.md#constraint-terms-and-provenance).
  The compiler registration and Laravel WHERE-builder callback are supported
  for `equals`. Other operators and live witness options remain internal.
- Replace product reads of grant rows and source slots with
  `ResourceGrantInventoryService`. Pass the exact organisation to every
  grant-row read, or pass `INSTANCE_BOUNDARY` explicitly for instance grants.
  `sourceSlots()` is global maintenance metadata for replay protection.
  Use `CredentialCeilingService` to inspect
  and rebind enumerated credential ceilings and `ResourceGrantData::roleBinding()`
  to build a role selection. Existing grants and role bindings need no data
  migration. The [governance callback contract](docs/public-api.md#governance-callbacks)
  documents the audit fields, callback timing and replacement order.

### No `schema_version` column

- Nothing to do: the package tables keep their shape and gain no
  `schema_version` column before 1.0. The reason is recorded in
  `docs/decisions/2026-12-01-no-schema-version.md`.

### Nothing deprecated ships in 1.0

- `PrincipalDirectoryContract::eraseUser()` is removed. Delete users only through the
  product's erasure orchestrator, which runs `Erasure\AccessEraser` (it
  erases and unlinks the principals) before it hard-deletes the user row.
  `UserHasPrincipalsException` still refuses an Eloquent hard delete of a
  user who has principals.
- The externa compatibility gate is removed: `Contracts\LegacyGateBeforeContract`
  and the config keys `access.use_package_gate`, `access.gate_shadow` and
  `access.gate_shadow_log_channel` (env `ACCESS_USE_PACKAGE_GATE`,
  `ACCESS_GATE_SHADOW`, `ACCESS_GATE_SHADOW_LOG_CHANNEL`). `GateBefore` is
  always the one `Gate::before`. Delete the three keys from a published
  `config/access.php`: one left at its old default is ignored, one that asks
  for the legacy gate (`use_package_gate` not `true`, `gate_shadow` not
  `false`) stops the boot.

### The 1.0 schema

The `create_` migrations of the group, principal and resource grant tables
changed before the freeze.

- every date column of `user_groups`, `user_group_user`, `user_group_role`
  and `principals` is `dateTime` (MySQL `TIMESTAMP` ends in 2038).
- `user_groups` has a stored `deletion_key` (`''` while a group is active,
  its `public_id` once soft-deleted), and both unique keys end with it, so a
  soft-deleted group no longer reserves its name or `external_id`.
- `user_groups.source_connection_public_id` scopes an external group ID to
  a connection. Local and single-connection rows can keep a null connection.
- Principal provenance uses nullable `source`, `source_connection_public_id`
  and `external_id`. The user and owner links both require restrictive
  foreign keys.
- **Grant effects (#145).** `resource_grants.effect` uses a case-exact
  `VARCHAR(96)`. Remove the old effect enum and its value CHECK while
  keeping the grant row-shape constraints. PHP validates effects and
  authorization fails closed for an eligible unrecognised effect. For a
  populated store, change the column through a product migration, preserve
  recognised values, and review and correct unrecognised values before
  serving traffic.

### Deploy checks

Run `php artisan access:check` against the write connection after applying
the schema changes. The command now inspects the live schema even when the
migration ledger shows the migrations as applied (#133). It checks
nullability, generated columns, indexes, unique keys, foreign keys and
required checks or triggers. The resource grant checks run when the feature
is enabled. Product-owned group and principal tables may use the supported
legacy shapes described in the [public API](docs/public-api.md#tables).

For ordinary lookup indexes, the required columns must be the leading
columns in the documented order. Extra trailing columns are valid
(#135). Primary and unique keys must enforce the exact required columns.

### Upgrading from a beta

The RC reset applies to disposable `0.1.0-beta.2` and `0.1.0-beta.3`
databases. Use the populated-store procedure below for data you need to keep.
Laravel records migration filenames, so `php artisan migrate` will not replay
a create migration that ran on a beta. The pre-RC schema widens provisioning
sources to 96 characters and stores tagged grant digests and epoch keys.
The package now interprets principal and group dates as UTC, regardless of
`app.timezone`. The group pivots `user_group_user` and `user_group_role` use
their column pair as the primary key, as required by managed MySQL with
`sql_require_primary_key`.

Move any values from `ACCESS_API_GUARDS`, `ACCESS_WEB_GUARDS` and
`ACCESS_PERMISSION_ENUM` into the product's `config/access.php`. Set
`api_guards` and `web_guards` to arrays of guard names and `permission_enum`
to the enum class when using `SpatiePermissionVocabulary`. Replace old
`env()` calls in a copy published from a beta and rebuild the config cache.

1. Select the disposable beta database in the application's configuration.
   `php artisan migrate:fresh --seed` drops **every** table on that connection.
2. Replace any package-owned published beta migration copies with the RC
   versions. Remove superseded beta copies and republish with
   `php artisan vendor:publish --tag=access-migrations` and, if enabled,
   `php artisan vendor:publish --tag=access-resource-migrations`. Remove the
   previous copies with matching basenames too so publishing writes the RC
   file for every migration. Keep product-owned migration files and ensure
   the host's users, roles, groups and principals are created before resource
   grants.
3. Run `php artisan migrate:fresh --seed` with the new package installed.
4. Run the [deploy checks](#deploy-checks) before serving traffic.

Deploy [NFKC-aware password hashing](docs/decisions/2026-12-13-password-normalisation.md)
to all password-authenticating processes together. Older processes compare
the original bytes and can reject a newly normalised password. Current
processes verify raw beta hashes and rehash eligible passwords on sign-in,
with `hashing.rehash_on_login` enabled. Existing account passwords need no
bulk migration.

For a populated database, preserve the existing data and bring the schema
up to date with product migrations. Rehearse on a copy and compare the
stored grants and effective access before deploying. A populated Externa
1.x database follows the [group rehearsal](docs/externa-groups-rehearsal.md).

Replace imports, type hints and container bindings for
`Qiick\Access\Principals\PrincipalDirectory` with
`Qiick\Access\Contracts\PrincipalDirectoryContract`. Use public group and
role UUIDs in `ResourceGrantData` and grant inventory lookups. Update
governance consumers to the [public snapshot fields](docs/public-api.md#governance-callbacks).

### After the RC

The `v1.0.0-rc.1` tag freezes the published migrations. Keep those files and
basenames intact. Add a new, additive migration for each later schema
change. Test the upgrade from the previous release on a populated database
and verify that existing rows, public IDs, relationships and effective
grants survive. Keep the previous application version usable against the
expanded schema so an application rollback preserves the data.

### Export

`Export\AccessExporter::export($userId, $userPublicId, $publicIds = [],
$organisationId = null)` returns this package's part of a person's data
export. It takes no mode and no free-text identifiers. `$publicIds` are
checked like the eraser's but never make a record the person's: principals
belong to the person through their stored user link only, so passing ids
cannot export someone else's data. The product's export orchestrator calls
it with the person's ids and organisation scope and merges the result with
the other packages' exports.

### SuperAdminGuard constructor

`SuperAdminGuard` drops its third argument (`DatabaseManager`): the guard now
transacts on the connection of `ActiveUsersContract::query()`. Products that
resolve it from the container need no change; code that calls
`new SuperAdminGuard($resolver, $activeUsers, $database)` drops `$database`.

`wouldLeaveNoActiveSuperAdmin($change, $lock = null, $authorize = null, $attempts = 1)`
now owns its transaction. It and `ExclusiveSuperAdmin::write()` first take
the super-admin mutex, the `super_admin` row of the new `access_locks` table
(migration set `locks`, on by default; an app that turns
`access.migrations.locks` off creates the table on the users' connection
itself, and `access:check` asks for it). Inside another transaction on that
connection (a test transaction, a caller's own `DB::transaction()`) the guard
runs in a savepoint, at any committed isolation level. When that outer
transaction's snapshot predates another super-admin write, both throw a
`PDOException` with SQLSTATE 40001 before any callback runs: the owner of
the outer transaction retries it (`DB::transaction(..., $attempts)` does).
The guard refuses READ UNCOMMITTED with a `LogicException`, SQLite's
`read_uncommitted` pragma included. Write every super-admin change on the
active users' connection, through the guard or `ExclusiveSuperAdmin::write()`:
another write takes no mutex.

A product that wrapped the guard in its own retryable transaction (lock the
rows the write hangs on, lock the users, re-authorise, then call the guard)
splits that work: the locks go into `$lock`, the re-authorisation into
`$authorize`, and its retry count into `$attempts`. The guard runs `$lock`,
then locks candidate active users and their roles, then `$authorize`, then the
change:

```php
// Before
DB::transaction(function () use ($user, $actor): void {
    $this->lockUsers([$user->id]);
    Gate::forUser($actor)->authorize('delete', $user);
    $guard->wouldLeaveNoActiveSuperAdmin(fn () => $this->delete($user));
}, 3);

// After
$guard->wouldLeaveNoActiveSuperAdmin(
    change: fn () => $this->delete($user),
    lock: fn () => $this->lockUsers([$user->id]),
    authorize: fn () => Gate::forUser($actor)->authorize('delete', $user),
    attempts: 3,
);
```

`$lock` uses locking reads only (`lockForUpdate()`): a plain read there fixes
the InnoDB snapshot before the guard's locks, and the recount could miss a
demotion committed while it waited. No callback keeps state across
attempts.

### Role suffixes and clearer names

The public types renamed in this beta use their role suffixes. Their config
keys, stored values (enum backing values), events and behaviour are the same.
There are no aliases: update imports, bindings, type hints and route
middleware with the table below (a search and replace on the short name is
enough), then clear the config and route caches.

| Previous class | Current class |
| --- | --- |
| `Contracts\ActiveUsers` | `Contracts\ActiveUsersContract` |
| `Contracts\ActorResolver` | `Contracts\ActorResolverContract` |
| `Contracts\ApiActorScopeCheck` | `Contracts\ApiActorScopeCheckContract` |
| `Contracts\AuthorizationResponder` | `Contracts\AuthorizationResponderContract` |
| `Contracts\GroupRoleSource` | `Contracts\GroupRoleSourceContract` |
| `Contracts\LegacyGateBefore` | removed (see "Nothing deprecated ships in 1.0") |
| `Contracts\ListsAllGroupRoles` | `Contracts\ListsAllGroupRolesContract` |
| `Contracts\PermissionVocabulary` | `Contracts\PermissionVocabularyContract` |
| `Contracts\RoleCatalog` | `Contracts\RoleCatalogContract` |
| `Contracts\TeamContext` | `Contracts\TeamContextContract` |
| `Contracts\TwoFactorPolicy` | `Contracts\TwoFactorPolicyContract` |
| `Contracts\TwoFactorResponder` | `Contracts\TwoFactorResponderContract` |
| `Contracts\ActorContext` | `Data\ActorContextData` |
| `Contracts\ActorKind` | `Enums\ActorKindEnum` |
| `Principals\DeactivationReason` | `Enums\DeactivationReasonEnum` |
| `Http\EnsureTwoFactorIsEnabled` | `Http\Middleware\EnsureTwoFactorIsEnabledMiddleware` |
| `Http\EnsureUserHasPermission` | `Http\Middleware\EnsureUserHasPermissionMiddleware` |
| `Http\Concerns\AuthorizesWithPermission` | `Http\Concerns\AuthorizesWithPermissionTrait` |
| `Console\CheckAccessCommand` | `Console\Commands\CheckAccessCommand` |

All names are under `Qiick\Access`. Re-register the middleware aliases
(`permission`, the 2FA gate) with the new class names. Two named arguments
changed: `EffectivePermissionResolver::hasPermission()`,
`hasAssignedPermission()` and `isWithinOwnerCeiling()` take
`shouldBypassCache:` instead of `fresh:`, and
`AccessContext::beginJob()` / `endJob()` take `isAsyncConnection:` instead
of `async:`. Positional calls need no change. Drain queued jobs that
serialise an `ActorContext` before deploying.

The [migration tags](docs/public-api.md#migrations) publish the fixed
filenames. Laravel records a package-loaded migration and its published
copy under the same basename. Turn off a set's loader when the product
takes ownership of its schema.

The group-table create migration now includes a nullable
`user_group_user.starts_at` dateTime column. Fresh databases get it when
they migrate; an existing beta database gets it from the cutover in "The 1.0
schema" above. Leaving it null preserves existing grants.

Package timestamps use UTC. If a populated database stored principal or
membership dates as local wall time, convert them from their original time
zone before deploying the new reader. Direct SQL writes must supply UTC.

The group-table create migration also includes the identity-provider
columns. This is schema only: nothing reads them before 1.0.

- `user_groups.source`: string(96), nullable.
- `user_groups.external_id`: string, nullable, with a NO PAD binary
  collation on MySQL (`utf8mb4_0900_bin`) and MariaDB (`utf8mb4_nopad_bin`)
  so `'abc'` and `'abc '` stay distinct as on SQLite and PostgreSQL.
- The unique index `user_groups_organisation_source_external_unique` on
  (`organisation_key`, `source`, `external_id`, `deletion_key`) (see "The 1.0
  schema").
- `user_group_user.source`: string(96), nullable.
- `user_group_user.granted_by`: nullable, indexed, foreign key to the users
  table with `ON DELETE SET NULL`.

Null in all of them keeps today's behaviour. An existing beta database gets
every column, the NO PAD collation and the unique key from the cutover in
"The 1.0 schema" above. Products that own their group tables add the same,
or `AssertsGroupTablesSchema` fails.

## 0.1.0-beta.3

No schema change: a database migrated with `0.1.0-beta.2` needs no refresh.

- `PrincipalDirectory::eraseUser()` is deprecated (removed in 2.0.0). Delete
  users only through the product's erasure orchestrator. It writes the
  resumable `erasure_requests` row, runs `Erasure\AccessEraser` with the
  other erasers and deletes the user row itself. `AccessEraser` dispatches
  only `SubjectErasedEvent` after commit, never `PrincipalDeactivatedEvent`,
  so a revocation listener on that event is not reached on this path.
  Revoke credentials as an orchestrator step of its own. Before the erasers
  run, take the ids of the user's principals and all their descendants from
  the snapshot, while the ownership links still exist. Then revoke every
  credential of those principals, idempotently, so a resumed request does
  it again safely. Use-time checks already refuse keys of an inactive
  principal, but the keys are not revoked until this step runs. Prove it in
  the product's C17 test.
- `GateBefore` takes no constructor argument any more: resolve it from the
  container (`app(GateBefore::class)`) or build it with `new GateBefore`.

- Rename the principal event listeners' types:
  `Qiick\Access\Principals\PrincipalCreated` →
  `Qiick\Access\Events\PrincipalCreatedEvent` and
  `Qiick\Access\Principals\PrincipalDeactivated` →
  `Qiick\Access\Events\PrincipalDeactivatedEvent` (listeners,
  `Event::listen()`, `Event::fake()` and `$listen` maps). Deploy it as a
  cutover: drain queued listeners of the old events under the old code
  first (their payloads name the old classes), then run `event:cache` again
  if the product caches events, and restart queue workers and Octane, so
  the API-key revocation listener is never skipped.
- Add `php artisan access:check` to the deploy pipeline and to the
  product's `<app>:upgrade`, after the migrations.

- API keys of a super-admin owner: `EnsureUserHasPermission`,
  `AuthorizesWithPermission` and `PrincipalCeiling::allows()` now allow
  every permission of the vocabulary that the key's scopes cover (decision
  [2026-11-26](docs/decisions/2026-11-26-super-admin-key-ceiling.md)).
  Replace `hasAssignedPermission()` with `isWithinOwnerCeiling()` wherever
  the product computes a key ceiling (grantable scopes, key authorizers), so
  issuance and use agree. Rename the site in `access.direct_checks` too.
- Add `new ExclusiveSuperAdminRoleRule` to the role field of user create and
  update requests; super-admin combined with another role is then a 422.
  Accounts that already hold super-admin and other roles keep working; clean
  them up in the product's upgrade command if you want the new rule to hold
  for old rows.
- Super-admin stands alone across every team, directly and through groups
  (Excubia #474). It is fail-closed on read: a user holding super-admin
  together with any other role gets no super-admin bypass, only the other
  roles' permissions. The resolver logs a warning and dispatches
  `Events\SuperAdminBypassWithheldEvent`. Listen to it to notify your
  security log or the other super-admins. Such an account stays protected:
  `SuperAdminGuard::isProtectedFrom()` now follows
  `holdsSuperAdminRole()`, the assignment, not the bypass. Clean up mixed
  accounts before deploying: `php artisan access:check` lists them.
- Route every role and group write (forms, OIDC role sync, API, your
  commands) through `app(ExclusiveSuperAdmin::class)->write($users, fn ()
  => ..., $actor)`. Pass every user the write affects: for a group change,
  every member before and after. One transaction locks them, checks the
  result and rolls back with `ExclusiveSuperAdminException`. Pass the acting
  user: a write that makes someone an effective super-admin is refused
  unless that actor may manage super-admins. Pass `null` only for trusted
  system writes, such as OIDC sync or your commands. The actor's authority
  is read before the write, so a write never grants the authority that
  allows it. Do not open a transaction around `write()`, except one whose
  first statement locks these users
  (`SuperAdminGuard::wouldLeaveNoActiveSuperAdmin()` does that). On InnoDB
  an earlier plain read would fix an older snapshot. `access:check` fails
  when the bound `GroupRoleSource` is not the package one, because it
  cannot list super-admins through the product's groups.
- With teams on, a custom `GroupRoleSource` must implement
  `Contracts\ListsAllGroupRoles`. Without it the package cannot see other
  organisations' groups, so it withholds every super-admin bypass.


- Use `EffectivePermissionResolver::isActorSuperAdmin($actor)` for super-admin
  authority in policies. Replace acting-user role checks, including in policy
  `before()` methods. `SuperAdminGuard::canManageSuperAdmins()` and
  `isProtectedFrom()` now apply the same actor-aware rule. AC9 reports
  role-only super-admin checks in policies. Use `isProtectedFrom()` for
  protected accounts and `isSuperAdmin($target)` in domain services that read
  subject role membership. See
  [adoption](docs/adoption.md) for the policy regression test setup.
- `PrincipalDirectory` adds `markErased(Principal $principal): void`. Custom
  implementations must add it. Call it for each principal of type `user` in
  the product's soft-delete transaction. The tombstone retains the user link
  and keeps the original deactivation time if the principal was already
  inactive. Use the separate erasure flow for permanent user deletion.
- A published `config/access.php` that lacks a nested key now gets the
  package default for it, at every depth; a list the product sets (guards,
  principal types, exempt routes) still replaces the default whole. Boot now
  fails on a present but invalid value, naming the key: guard, type and
  route lists must be lists of strings, `principals.types` non-empty, the
  migration switches, `trust_api_guard_in_console` and
  `principals.organisation_required` real booleans (`"1"` in `.env` is a
  string), `users_table`, `group_member_model` and `gate_shadow_log_channel`
  null or a non-empty string, `permission_enum` null, empty or a backed enum
  class, and `principals.model` a `Principal` subclass.

## 0.1.0-beta.2

- The `create_principals_table` migration adds an index on
  `principals.created_by` (pre-1.0, so the create migration changed). A
  database migrated with `0.1.0-beta.1` either runs `migrate:fresh` or adds
  the index once: `CREATE INDEX principals_created_by_index ON principals
  (created_by)` (MySQL and MariaDB already have one from the foreign key).
- Boot fails when a database connection in `database.connections` reports
  a name other than its key: a `name` option at the top level, in a read,
  write or direct variant or in its URL's query. A `name` nested anywhere
  else and a dot in a connection key fail as well. Remove that `name`, and
  move a nested connection to its own key without a dot.
- Group roles count only for exactly `access.group_member_model` (else
  `auth.providers.users.model`) on the default connection. A product with
  single-table inheritance sets `access.group_member_model` to the subclass
  it authenticates. A non-Eloquent member model (`GenericUser`) gets no
  group roles: bind your own `GroupRoleSource` for it. The multi-database
  invariants are in `docs/adoption.md`.

## 0.1.0-beta.1 (first tagged pre-release)

There is no earlier version. A product adopting 0.1.0-beta.1 follows
`docs/adoption.md`; the points that change existing product code:

- Migrations are switched per set with `access.migrations.groups` and
  `access.migrations.principals` (both `true` by default). A product that
  keeps its own group tables (externa 1.x) sets `groups` to `false`. The
  pre-release key `access.migrations.load` makes boot fail.
- Every guard in `auth.guards` is classified in `access.web_guards` or
  `access.api_guards`, or boot fails (Sanctum: add `'sanctum'` to the array).
- Product permission middleware and FormRequest helpers are replaced by
  `EnsureUserHasPermission` (alias it as `permission`) and
  `AuthorizesWithPermission`; Policies check permissions through the resolver,
  never `$actor->can(<permission>)`.
- `principals.user_id` is `ON DELETE RESTRICT`: deleting a user who has a
  principal fails. After every `migrate` run the provider restores the table
  rules SQLite drops on a rebuild (`AccessSchema::ensureConstraints()`).
- Every user deletion flow (Fortify / Jetstream `DeleteUser`, admin actions,
  console commands, `model:prune`) goes through
  `PrincipalDirectory::eraseUser($user, fn ($user) => $user->forceDelete())`.
  The callback must hard-delete the row: with `SoftDeletes`, `delete()` keeps
  it, so `eraseUser()` throws and rolls back. A direct delete of a user with
  principals throws `UserHasPrincipalsException`.
- New config keys `access.use_package_gate` (default `true`),
  `access.gate_shadow` (default `false`) and `access.gate_shadow_log_channel`
  for externa's switch to the package `Gate::before`. Nothing
  changes with the defaults; a published config does not need them. They are
  removed in v2.
- The group migration changed before its first install: `user_groups.name`
  is no longer globally unique; `organisation_key` (stored, generated) and a
  unique (`organisation_key`, `name`) replace it. A local database migrated
  from a development build needs `migrate:fresh`.
