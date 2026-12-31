# Changelog

All notable changes to **laravel-access** (`qiick/laravel-access`) are
documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0-rc.15] - 2026-12-31

### Changed

- **Docs.** The recovery guide tells products that their recovery mutation must revoke the person's own API keys and OAuth grants and end their other sessions, and warns against a `replacementPurpose` equal to the consumed purpose. `ResourceRoleDelegationContract::assertGroupChange()` documents what `$roleIds` means for `group-membership`.

### Fixed

- **Instance super-admin bootstrap.** With resource grants enabled, `BootstrapInstanceSuperAdminAction` refuses an instance group that has resource grants, advances the new member's `instance-member` epoch and records the new governance operation `instance-super-admin-bootstrap`.

### Security

- **Factor recovery.** A wrong code at `confirmFactorRecovery()` now counts toward the recovery-code authenticator limit, and confirmation is refused with `429` at 100 stored failures, as in `verify()`. A correct code clears the counter.

### Upgrade notes

- Make the product's `ResourceGrantGovernanceContract::record()` accept the `instance-super-admin-bootstrap` operation.

## [1.0.0-rc.14] - 2026-12-31

### Added

- **Record IDs.** `RecordIdParserService` reads record IDs from request input and `Rules\RecordIdRule::integer()` / `uuid()` validates them in FormRequests. Integer IDs are a positive `int` or a digit string without sign, padding or leading zero within the `int` range. UUIDs are the canonical lowercase form. Booleans, floats (also `1.0`), arrays, null and empty values are refused, and the list methods accept only lists. See [Record IDs](README.md#record-ids).

### Changed

- **Project governance.** The governance and contribution guides document maintainer responsibilities and private reporting. The code of conduct includes the full Contributor Covenant 2.1.

- **Standards sync.** Pin app-ui to `191068cc` (visible Markdown markers instead of hidden HTML comments, app-ui #526). Aligns with qiick-io/externa-core #1161 and qiick-io/signaculum-core #578.

### Fixed

- **Mutation.** Publish tests write into a directory of their own and clean up that path, so a mutant can no longer delete Testbench's shared migrations directory (#237, #239).

### Security

- Security fixes, see the published advisory GHSA-5gcw-2cqh-mxcp.
- **Group assignments.** `WriteResourceGroupAction::syncMembershipAndRoles()` validates member keys strictly and writes only the keys of the users it checked. The delegation hook receives the new role set for each new member. See [UPGRADING.md](UPGRADING.md#from-100-rc13-to-100-rc14).
- **Factor recovery.** Rejected codes in `StepUpService::confirmFactorRecovery()` count toward the step-up session failure limit.

### Upgrade notes

- The release uses the existing schema, configuration and routes. See [Upgrading](UPGRADING.md#from-100-rc13-to-100-rc14) for record ID validation, stricter group member keys and step-up recovery failure counting.

## [1.0.0-rc.13] - 2026-12-29

### Added

- Product tests can use `Testing\StepUpFixtureService` to seed and inspect authenticator lockout counters, prepare local confirmation and inspect session invalidation (#233).

### Upgrade notes

- Replace direct step-up store, state and session access in product tests with the fixture service. The release uses the existing schema, configuration and routes. See [Upgrading](UPGRADING.md#from-100-rc12-to-100-rc13).

## [1.0.0-rc.12] - 2026-12-29

### Added

- **Installation.** Use `BootstrapInstanceSuperAdminAction` to assign the first instance super-admin in a verified setup flow. `InstanceSuperAdminBootstrappedEvent` provides the group and user public IDs for auditing after commit (#230).

### Upgrade notes

- The package uses the existing schema, configuration and routes. See [UPGRADING](UPGRADING.md#from-100-rc11-to-100-rc12) to adopt the bootstrap action and its audit event.

## [1.0.0-rc.11] - 2026-12-28

### Added

- **Product integrations.** Public APIs for the shared authority lock, atomic group membership and role sync, the configured users table and principal-aware deletion protection, grant integrity and effective actor inventory, and step-up factor recovery and session revocation (#226).

### Upgrade notes

- The package uses the existing schema, configuration and routes. See [UPGRADING](UPGRADING.md#from-100-rc10-to-100-rc11) for the deployment check and public entry points that replace calls to package internals.

## [1.0.0-rc.10] - 2026-12-27

### Changed

- **Deactivated accounts.** `access:check` warns when `ActiveUsersContract` is not bound, because a deactivated account then keeps its permissions until its session ends. The exit code stays the same.
- **Test fakes.** `FakeTwoFactorPolicy`, `FakeRoleCatalogService`, `FakeTwoFactorResponderService` and `FakeAuthorizationResponderService` throw a `LogicException` when a Laravel application builds them outside a unit-test run.
- **Step-up.** The verify endpoint refuses more than 60 submissions per account each minute with `429`. Verify and callback requests without a live attempt no longer lock the account's state, and later ones no longer write to the cache once a limit is reached. Concurrent requests that cross a limit together can each still write. The guide now separates resetting the failure counter from binding a disabled authenticator again.

### Security

- Security fix. Advisory follows at release.

### Upgrade notes

- See [UPGRADING](UPGRADING.md#from-100-rc9-to-100-rc10) for the rc.10 upgrade steps.

- Bind these four fakes in test code only. An application that binds one outside `APP_ENV=testing` now fails when it builds it.
- With step-up enabled, check that the product calls `StepUpService::resetAuthenticator()` after each successful full sign-in with a factor and after a verified recovery.

## [1.0.0-rc.9] - 2026-12-26

### Added

- **Public API.** `StepUpResponseData`, which `StepUpService::begin()` and `verify()` return, is now `@api`: products read its `status` and `body`. Only the package builds one.

### Changed

- **Contract reference.** [docs/reference-contracts.md](docs/reference-contracts.md) now lists every public contract, also those for principals, resource grants and step-up. The code is unchanged.

- **Public API.** The constructors of `PerimeterEvaluatorService`, `WriteResourceGrantAction`, `SyncResourceRolesAction`, `ResourceGrantContainmentService`, `WriteResourceGroupAction`, `StepUpService` and `StepUpProtectionService` are now `@internal`, like the one of `CredentialCeilingService`. They take `@internal` services, so only the container can build them. One parameter name stays supported: `app()->makeWith(PerimeterEvaluatorService::class, ['registry' => $registry])`. A test keeps `@internal` types out of every public signature.

- **Publishing everything at once.** `php artisan vendor:publish --all` no longer writes a second copy of Spatie's permission migration. The package's copy is published only with `--tag=access-permission-migrations`, which stays the install step.

- **Support policy.** `SECURITY.md` says how long a major version is supported. The current major version gets every fix. The previous one gets security fixes for 6 months after the next one ships, and never past the end of security support of the newest Laravel version it supports. New Laravel versions are added in minor releases.

### Fixed

- **Numeric passwords.** Random digits are no longer refused because they contain the look-alikes of a short name such as "Lisa" (1, 1, 5, 4) somewhere in that order. The name written in digits, such as `1154-2026-2027`, is still refused.
- **Resource grant constraints.** A constraint with a `value` must now name its `operator` and no other key. With an empty `values` list next to the value, it skipped the type and size checks. The grant gave no access, but its stored constraints did not match what it enforced.

### Security

- Security: fixes GHSA-cp83-pm58-gq9c

- **Password minimum.** Invisible characters, such as zero-width spaces, stay allowed but no longer count towards the minimum length. A password of 15 of them was accepted.

### Upgrade notes

- Pass the acting user to `ExclusiveSuperAdmin::write()` wherever a person asked for the write. See [UPGRADING](UPGRADING.md#from-100-rc8-to-100-rc9).

- Resolve the services whose constructors are now `@internal` (see **Public API** above) from the container instead of calling `new`.

- The password rule applies to new passwords only. Existing accounts can still sign in.

## [1.0.0-rc.8] - 2026-12-24

### Added

- **Permission migration tag.** `php artisan vendor:publish --tag=access-permission-migrations` publishes Spatie's permission migration with a date before the package's group tables.

- **Convert integer team columns.** `AccessSchema::convertTeamKeysToUuid()` changes Spatie's three team columns from integers to the UUIDs of your organisations, from a migration in your product. It keeps every role and assignment, and stops before the first change when a team has no matching organisation. See [docs/adoption.md](docs/adoption.md#convert-integer-team-columns).

### Changed

- README and install docs no longer pin the current release candidate. Install with `qiick/laravel-access:^1.0@rc` until `1.0.0`. The Packagist badge includes prereleases.

- **Contributing:** a pull request now records its changes in its own file in `changelog.d/` instead of `CHANGELOG.md`. The release pull request folds the files into the new version section. CI fails when a pull request adds lines under `[Unreleased]`.

- **Group membership writes.** `WriteResourceGroupAction::addMember()` and `removeMember()` check only the user whose membership changes, so their cost no longer grows with the size of the group. Role syncs, deletions and restores, and `ExclusiveSuperAdmin::write()` over many users, now find possible super-admins with a few set queries instead of about six queries per user. The super-admin rules are unchanged. All other role and group writes wait on the same lock, so they wait less.

### Fixed

- **Fresh install on MySQL, MariaDB and PostgreSQL.** Spatie's migration, published with its own tag, runs after the group tables that reference its roles table, and `migrate` failed with a foreign key error. On MySQL it also left half-created tables. A new first group migration now stops before anything is created and names the fix. Installations that already have the group tables only record it.
- **Install steps.** The README now lists the steps in an order that boots: the previous `composer require` and `vendor:publish` commands both failed before the config and bindings existed.

- **`access:check` and integer team columns.** With Spatie teams on, the command now fails when a team column is an integer while organisations are UUIDs. PostgreSQL cannot compare the two, and MySQL can match the wrong organisation.

- **Grant retention.** A very large `access.resource_grants.prune_days`, such as `PHP_INT_MAX`, moved the cutoff into the future, and `access:prune-resource-grants` deleted live and just revoked grants. Values above 36500 days now count as 36500.
- **Erasure and deadlocks.** `AccessEraser::erase()` reports a deadlock or serialization failure as a `DeadlockException`, so `DB::transaction($callback, $attempts)` retries. Other database errors name their SQLSTATE. No message contains the subject's identifiers, including a deadlock inside a product transaction, which exposed them before.

### Security

- **Password policy.** An account can no longer use its own email address as its password, also with digits or symbols added. Only the part before the `@` was compared.

- **Password policy.** A password of nothing but whitespace, and one that only repeats a context-specific word such as `qiick-qiick-qiick`, are now refused.
- **Two-factor exemptions.** Boot and `access:check` refuse a bare `*` in `access.two_factor.exempt_route_names`, which turned two-factor authentication off for every named route.

- **Queued jobs of API actors.** A job dispatched by an API actor that only its guard identifies (`access.api_guards`, without `AccessContext::enter()`) now carries that actor to the worker. Before, the job ran as unattended, without the limits of an API actor.

- **Organisation isolation.** With Spatie teams on and `TeamContextContract` left at the default `NoTeamContext`, a permission check could return the answer of the organisation checked earlier in the same request or job. The resolver cache now also follows Spatie's own team id, an owner ceiling is empty when the team context cannot reach the principal's organisation, and boot and `access:check` refuse this setup. Products that bind `SpatieTeamContext` were not affected.
- **Integer team columns.** Group role checks compare organisation ids as text. On MySQL, a UUID organisation could match an integer team that equals its leading digits; on PostgreSQL the check failed with a database error.

### Upgrade notes

- Replace a bare `*` in `access.two_factor.exempt_route_names` with the names of the routes that must stay open, or the application does not boot.

- With `permission.teams` on, bind the team context in a service provider before you upgrade, or the application does not boot: `$this->app->singleton(TeamContextContract::class, SpatieTeamContext::class);`

- Run `php artisan migrate`, then `php artisan access:check`. See [UPGRADING](UPGRADING.md#from-100-rc7-to-100-rc8).

## [1.0.0-rc.7] - 2026-12-22

### Upgrade notes

- Review the account activity binding, group write authorization and step-up
  configuration in [UPGRADING](UPGRADING.md#from-100-rc6-to-100-rc7).
  No schema migration is required.

### Security

- Security: fixes GHSA-8x9w-22g5-6xwx

### Changed

- The tag-push `signed-tag` job moved from `security-release.yml` into `.github/workflows/signed-tag.yml`, so a `v*` tag push reports one `signed-tag / verified` check. Release-time verification stays in `release-sbom.yml`.

## [1.0.0-rc.6] - 2026-12-22

### Upgrade notes

- Call `EffectivePermissionResolver::preload($users)` before a list of
  existing policy or resolver checks. Those existing calls are unchanged.
  No schema migration is required. See
  [UPGRADING](UPGRADING.md#from-100-rc5-to-100-rc6).

### Added

- Preload effective permission facts for a batch of users in the active team
  through the request-scoped resolver ([#76](https://github.com/qiick-io/laravel-access/issues/76)).

### Fixed

- Invalidate resolver grants after package group writes, role permission
  changes, erasure and transaction rollback.

## [1.0.0-rc.5] - 2026-12-21

### Upgrade notes

- Wrap custom password sign-in callbacks in `PasswordSignInTimeboxService` and tune `auth.timebox_duration` for the deployment. No schema migration is required. See [UPGRADING](UPGRADING.md#from-100-rc4-to-100-rc5).

### Security

- Add `PasswordSignInTimeboxService` with a configurable 500 ms–5 s budget for
  failed password sign-ins, allowing for both Argon2id verification passes.
  Products must [wrap their sign-in callbacks](UPGRADING.md#password-sign-in-timebox)
  and tune the duration for their deployment.

### Changed

- `SECURITY.md` names `1.x` as the supported line, with its end date set at
  the 1.0.0 release, and states that security fixes ship as separate patch
  releases with a CVE ID ([#93](https://github.com/qiick-io/laravel-access/issues/93)).
- Pull request titles accept the `security` commit type, and the standards
  check now enforces the export convention (F37).

### Documentation

- [ADR 0011](docs/adr/0011-keep-established-public-names-at-1-0.md) records
  that the existing public class and config key names stay unchanged at 1.0,
  guarded by an allowlist test.

## [1.0.0-rc.4] - 2026-12-17

### Upgrade notes

- See [Upgrading from RC.3](UPGRADING.md#from-100-rc3-to-100-rc4) for the
  Composer update, lost-passkey recovery guidance and CI mirror details.

### Fixed

- Allow local and linked accounts with confirmed TOTP to use a saved recovery
  code once for lost-passkey replacement ([#174](https://github.com/qiick-io/laravel-access/pull/174)).

## [1.0.0-rc.3] - 2026-12-17

### Upgrade notes

- See [Upgrading from RC.2](UPGRADING.md#from-100-rc2-to-100-rc3) for the
  Composer update and the linked-provider assurance checks to run before deploying.

### Changed

- Require strong linked-provider confirmation for every `StrongOrPasswordOnly`
  action, including local password changes, email changes and account deletion.
  The package checks assurance for every linked account when issuing and
  consuming proofs ([#169](https://github.com/qiick-io/laravel-access/pull/169)).

## [1.0.0-rc.2] - 2026-12-16

### Upgrade notes

- See [Upgrading from RC.1](UPGRADING.md#from-100-rc1-to-100-rc2) for the
  Composer update and the additive migration and configuration needed to
  enable step-up identity confirmation.

### Added

- Root `llms.txt` and a README "what / who / not for" section so agents, GitHub and Packagist share one description.
- Opt-in step-up identity confirmation for protected browser pages and
  sensitive actions, with product-supplied policy and authenticator bindings
  ([integration guide](docs/step-up.md), #158).
- [Architecture decision records](docs/adr/README.md) for the package's
  authorization, storage and security contracts (#161).
- Laravel Boost guidelines and a skill for adding permissions (#163).

### Fixed

- Linked identity provider confirmations require verified MFA evidence for
  strong assurance. Provider callback auditing has its own rate limit (#160).

## [1.0.0-rc.1] - 2026-12-13

### Upgrade notes

- Read [Upgrading from a beta](UPGRADING.md#upgrading-from-a-beta) for the
  config, API and schema changes from `0.1.0-beta.2` and `0.1.0-beta.3`.
  The reset applies only to disposable beta databases.
- The [public API](docs/public-api.md) and published migrations freeze at the
  RC tag. Later schema changes use additive migrations with a tested,
  data-preserving upgrade path from the previous release.

### Added

- Reusable test fakes for the role catalogue, authorization responder and
  two-factor contracts under `Qiick\Access\Testing`.
- One fleet password policy (NIST SP 800-63B-4): `PasswordPolicyService`
  registers `Password::defaults()` with a 15-character minimum by default
  (`PasswordPolicyEnum` strong 15, medium 12, weak 8), a 128-character
  maximum, no composition rules, the shipped common-password blocklist and
  an opt-in Have I Been Pwned range check (`access.passwords.breach_check`),
  with messages and length guidance in en, de and it.
- Argon2id password hashing: the provider sets `hashing.driver` to
  `argon2id`, and legacy bcrypt hashes still verify, for passwords under 72
  bytes without a NUL byte, and are rehashed on the next sign-in; legacy
  passwords of 72 bytes or more are reset. `access:check` probes both hash writers
  (the manager driver and the `Hasher` binding) with a hash round trip at the
  OWASP cost baseline that the `hashed` cast must accept, and warns in production about a
  `Password::defaults()` that breaks the policy. `medium` and `weak` need
  `access.passwords.mfa_required`, the rule refuses hash-shaped passwords and
  `PasswordPolicyService::validatedHash()` covers writers outside form
  requests. Requires Laravel 12.6 or later on the 12 line.
- Context-specific password words (NIST SP 800-63B-4): `ContextSpecificPasswordRule`
  is part of `PasswordPolicyService::rule()` and refuses a password that, as a
  whole, is a disguised `app.name`, `access.passwords.context_words` entry
  (`['qiick']` by default), word a product passes to `rule()`, or the
  account's email local part, name or username: NFKC and case folding,
  separators, digits and symbols anywhere, and common substitutions, with a
  four-letter minimum word length and bounded input.
  `PasswordPolicyService::forAccount()` and `validatedHash($password, $owner)`
  check the password owner on resets, admin edits and provisioning, and
  `access:check` warns in production when `Password::defaults()` skips the rule.

- Public `equals` compiler callbacks, a retained grant and source-slot
  inventory, and credential ceiling inspection and rebinding. The public API
  also documents role binding and synchronous governance snapshots.
- `Contracts\PrincipalNarrowingContract` lets products retire access mirrors
  inside the same transaction as principal deactivation and erasure, including
  owned descendants and ceilings. The default binding is a no-op. If a
  product hook throws, principal and epoch changes roll back with the mirror
  writes. `PrincipalDeactivatedEvent` is published after the outermost commit.
- Provider connection scopes for group and principal external IDs.
  The create migrations carry the new columns and
  keys, and principal erasure clears provenance on retained tombstones.
- A written Externa 1.x group migration and application rollback rehearsal.

### Fixed

- `access:check` inspects the live schema on the write connection even when
  Laravel has recorded the migrations. It reports drift in columns,
  generated keys, indexes, foreign keys and row constraints, including
  resource grants when enabled (#133). An ordinary lookup index may cover
  extra trailing columns. Primary and unique keys must match exactly (#135).
- Preserve the basenames of published package migrations so Laravel applies
  their dependencies in order and uses the same history for loaded copies.
- Use the MariaDB server's case-exact collation for resource grants and keep
  the group and principal generated keys consistent under the `mysql` driver.
- Key `user_group_user` and `user_group_role` on their pair with a primary key
  instead of a unique index, so the migrations run on MySQL with
  `sql_require_primary_key` (Laravel Cloud, DigitalOcean); `access:check`
  names a group pivot without it.
- Store and compare package timestamps in UTC under any application timezone.
- Refuse account erasure that would remove the last active super-admin. Native
  recounts load possible holders instead of the full active user set.
- Preserve the shared Spatie permission cache across queue and team boundaries.
- Fence all grant-row inventory reads to an explicit boundary and allow a
  credential ceiling with only revoked arms to receive a rebind.
- The shared group model guards provisioning and boundary fields in product
  fillable lists. The group policy checks the bound actor and refreshes the
  instance super-admin verdict. Lifecycle updates and group pivot mutations
  use the guarded group transaction when resource grants are enabled. The
  schema assertion rejects global names that prevent reuse across organisations.
- Resource group guards cover lifecycle upserts, explicit boundary updates,
  and user-side membership relations using `UserGroup::groupsFor()`.
- The super-admin guard works on MariaDB before 11.1 (10.11 LTS): its
  isolation check read `@@transaction_isolation`, which those versions do
  not have, so every super-admin write failed with error 1193. It now reads
  `@@tx_isolation` there. CI runs the engine tests on MariaDB 10.11 too.
- Resource perimeter SQL is shallower, so SQLite before 3.46 (Debian bookworm
  ships 3.40), whose parser stack is fixed, fits more product nesting before
  "parser stack overflow". Role witnesses and role bindings are flat `IN`
  subqueries or joins instead of an `EXISTS` inside an `EXISTS`, subject and
  term alternatives are no longer parenthesised one by one, an attribute with
  one operator has no operator group, and live grant representatives are
  grouped without a derived table. Results are unchanged. Tested depths on
  SQLite 3.40 and 3.45, as host `whereIn` subqueries around `constraintFor()`:
  six for a role-heavy perimeter, five for one with attribute terms, and two
  for a role-bound credential child, whose parent perimeter stays nested.
  Deeper nesting can still overflow there.

### Changed

- **Breaking (schema):** `resource_grants.effect` is a case-exact
  `VARCHAR(96)`. PHP validates effects, and `access:check` reports legacy
  effect storage or unrecognised values. See
  [The 1.0 schema](UPGRADING.md#the-10-schema) for the upgrade (#145).
- Resource types can register named candidate relations and pass a
  candidate to `constraintFor()` to authorize one branch of a multi-table
  projection. The deploy check validates the candidate's projected columns
  on the writer. Existing registrations and stored grants work as before
  (#141).
- Apply NFKC before password blocklist checks and Argon2id hashing, and
  count submitted Unicode code points for length limits. Successful
  sign-in upgrades Argon2id hashes that still verify against the original
  beta password bytes.
- **Breaking:** Resolve `Qiick\Access\Contracts\PrincipalDirectoryContract`
  in place of `Qiick\Access\Principals\PrincipalDirectory`. Grant DTOs and
  governance snapshots expose public IDs for group and role subjects.
- The pre-RC create migrations widen provisioning sources and version-tag both
  stored resource digests. Rebuild disposable beta databases with the updated
  create migrations and run `access:check`. See [Upgrading from a beta](UPGRADING.md#upgrading-from-a-beta).
- **Breaking:** `ResourceRoleDelegationContract::assertPrincipalActivation()`
  receives the existing principal's public UUID on reactivation and `null`
  on first creation. Update product adapters with the package upgrade.
- **Breaking:** Principal lifecycle events carry immutable `PrincipalData`
  snapshots. The withheld super-admin bypass event carries a nullable user
  public UUID.
- Freeze the resource-grant operators and trace-only provenance exercised by
  Instituta and Excubia. Other operators and live source witness options
  remain internal.
- Require PHP 8.4 or later.
- Documented why the package tables carry no `schema_version` column
  (`docs/decisions/2026-12-01-no-schema-version.md`). No schema change.
- **Breaking:** every public type carries its role suffix. The twelve
  contracts end with `Contract`, `ActorContext` becomes
  `Data\ActorContextData`, `ActorKind` and `DeactivationReason` move to
  `Enums\*Enum`, the two middleware move to `Http\Middleware\*Middleware`,
  `AuthorizesWithPermission` takes the `Trait` suffix and the check command
  moves to `Console\Commands`. The named arguments `fresh:` and `async:`
  become `shouldBypassCache:` and `isAsyncConnection:`. Stored values and
  behaviour are unchanged; UPGRADING.md maps every name (#94).
- The provider's `register()`, the config boot checks and the
  direct-check scanner are split into named steps, and comments and
  exception messages give the reason instead of a private design id. No
  behaviour changes (#94).
- Pint now requires a blank line before control-flow statements (#94).
- The migrations publish under the fleet tag `access-migrations`. The two
  migration switches stay, as a written exception to the fleet's single
  `migrations.load` (docs/decisions/2026-11-29-migration-switches.md) (#94).
- **Breaking (schema):** every date column of `user_groups`,
  `user_group_user`, `user_group_role` and `principals` is `dateTime`
  instead of MySQL `TIMESTAMP` (2038), and `user_groups` gains the stored
  `deletion_key` that both unique keys end with, so a soft-deleted group's
  name and `external_id` can be used again. The `create_` migrations
  changed: a beta database needs `migrate:fresh` (see
  [UPGRADING.md](UPGRADING.md#100-rc1)).
- The 2026-11-29 renames shipped without aliases.

### Removed

- **Breaking:** Set guard arrays and the permission enum in `config/access.php`
  in place of `ACCESS_API_GUARDS`, `ACCESS_WEB_GUARDS` and
  `ACCESS_PERMISSION_ENUM`. See [Upgrading from a beta](UPGRADING.md#upgrading-from-a-beta).
- **Breaking:** nothing deprecated ships in 1.0. `PrincipalDirectoryContract::eraseUser()`
  is removed (users are deleted through the product's erasure orchestrator,
  which runs `AccessEraser`), and so is the externa compatibility gate:
  `Contracts\LegacyGateBeforeContract` and the config keys
  `access.use_package_gate`, `access.gate_shadow` and
  `access.gate_shadow_log_channel`. A published config that still asks for
  the legacy gate stops the boot. See [UPGRADING.md](UPGRADING.md#100-rc1).
- **Breaking:** `SuperAdminGuard` no longer takes a `DatabaseManager`; it
  runs its transaction on the connection of `ActiveUsersContract::query()`.
  See [UPGRADING.md](UPGRADING.md#100-rc1).

### Fixed

- `SuperAdminGuard::wouldLeaveNoActiveSuperAdmin()` locks, recounts and
  rolls back on the active users' connection, so a change on a non-default
  users connection is undone when it would leave no super-admin.
- **Breaking (schema):** every super-admin write takes one mutex first, the
  `super_admin` row of the new `access_locks` table (migration set `locks`,
  switch `access.migrations.locks`), and bumps its version.
  `SuperAdminGuard::wouldLeaveNoActiveSuperAdmin()` and
  `ExclusiveSuperAdmin::write()` throw a retryable serialization failure
  (SQLSTATE 40001) when their transaction's snapshot predates another
  super-admin write, and the guard recounts with locking reads only (role
  pivots, role names, memberships and their groups, soft-delete state
  included). Before, a guard nested in a transaction that had already read
  could commit the last demotion: two pivot-only demotions, or a demotion
  next to a group soft-delete, left zero super-admins on MySQL / MariaDB
  REPEATABLE READ (session or one-shot) and PostgreSQL SERIALIZABLE. It now
  runs nested in a savepoint at READ COMMITTED, REPEATABLE READ or
  SERIALIZABLE, refuses READ UNCOMMITTED (SQLite's `read_uncommitted`
  pragma included), and forgets the resolver verdicts it read once it ends.
  It now owns its transaction: an optional `$lock` callback
  takes the caller's locks (locking reads only) first, the guard then locks
  the active users and their roles, an optional `$authorize` callback
  re-authorises against that locked state, and `$attempts` retries the whole
  transaction after a deadlock.
- The actor stamp and the Spatie team boundary treat a queue connection as
  in-process by its driver (`sync`, `deferred`, `background`), not by the
  name `sync`, so a deferred job restores the request actor and team.
- `PrincipalDeactivatedEvent` carries the stored reason when the principal
  was already deactivated, not the reason of the no-op call.
- A team-local role cannot take the reserved super-admin name in another
  letter case.

### Added

- `Export\AccessExporter`: the GDPR Art. 15 / 20 export (fleet F37) of one
  person's principals, group memberships and direct Spatie grants, from the
  stores `AccessEraser` writes, in the same organisation scope. Supplied
  public ids never make a record the person's.
- Group memberships can schedule access with a nullable `starts_at`.
  Existing beta databases need the column before upgrading. See
  [UPGRADING.md](UPGRADING.md#upgrading-from-a-beta).
- Schema for identity-provider groups ahead of SCIM / OIDC sync:
  `user_groups.source` and `external_id` (unique per source within an
  organisation), `user_group_user.source` and `granted_by` (null on delete,
  nulled by erasure). Null keeps today's behaviour. Existing beta databases
  need the columns before upgrading. See [UPGRADING.md](UPGRADING.md#upgrading-from-a-beta).

## [0.1.0-beta.3] - 2026-11-27

The 1.0 release-candidate groundwork: the frozen public API inventory and
security checklist, the exclusive super-admin rule on read and write, Octane
request isolation, `access:check`, nested config defaults and the shared CI
gates. Public APIs may still change in any 0.x minor. Migrations are
unchanged since `0.1.0-beta.2`.

### Upgrade notes

Behaviour changes that can affect a product (details in `UPGRADING.md`):

- A holder of super-admin and any other role gets no super-admin bypass:
  clean up mixed accounts (`php artisan access:check` lists them) and route
  role and group writes through `ExclusiveSuperAdmin::write()`.
- The principal events are renamed to `Events\PrincipalCreatedEvent` and
  `Events\PrincipalDeactivatedEvent`.
- Boot refuses an invalid `access.*` value, an explicitly null section, a
  group member model that is no class, on another connection or on another
  table than the group pivot.
- `GateBefore` takes no constructor argument.
- The erasure orchestrator revokes credentials itself.

### CI

- The shared app-ui package matrix (PHP 8.3–8.5 × Laravel 12/13 ×
  lowest/stable; PostgreSQL 17, MySQL 8.4, MariaDB 11.4) replaces the local
  one; MariaDB 10.11 leaves the matrix. Mutation covers every class in
  `src/` at ≥ 95% per class, the erasure suite has its own job, and a
  nightly run audits dependencies and opens an issue when it fails.

### Added

- A published `config/access.php` missing a nested key takes the package
  default for it (F1); lists stay the product's own. A present but invalid
  `access.*` value stops the boot with the key in the message
  (`AccessBootChecks::assertConfigValues()`).
- `php artisan access:check` (F2) for the deploy pipeline and the product's
  `<app>:upgrade`: runs the boot checks, builds the permission resolver and
  checks that the default database answers and has the Spatie and package
  tables; one line per problem, exit 1 on any.
- `EffectivePermissionResolver::isWithinOwnerCeiling()`: the owner ceiling
  behind an API key. A super-admin alone can now issue working keys: their
  ceiling is every permission of the vocabulary, never the Gate bypass
  (decision `docs/decisions/2026-11-26-super-admin-key-ceiling.md`).
- `Rules\ExclusiveSuperAdminRoleRule` rejects super-admin combined with any
  other role on a user's role list; other roles combine freely.
- Super-admin is exclusive on read and on write (Excubia #474): a holder of
  super-admin and another role (any team, direct or group) gets no bypass
  and `SuperAdminBypassWithheldEvent` is dispatched;
  `ExclusiveSuperAdmin::write()` runs a role or group write atomically and
  rolls it back when it breaks the rule;
  `EffectivePermissionResolver::holdsMixedSuperAdmin()` and the optional
  `Contracts\ListsAllGroupRoles` read every team.
- `PrincipalDirectory::markErased()` lets product soft-delete flows write a
  permanent membership tombstone for a principal of type `user`. Custom
  directory implementations must add the new interface method.

### Deprecated

- `PrincipalDirectory::eraseUser()`, removed in 2.0.0: products delete users
  only through their erasure orchestrator, which runs `Erasure\AccessEraser`.

### Changed

- `docs/public-api.md` is the frozen 1.0 inventory (classes, config keys,
  environment variables, commands, events, tables, frozen behaviour and the
  deprecation policy, moved from `UPGRADING.md`), checked by
  `tests/Arch/PublicApiTest.php`; `docs/security-checklist.md` maps every
  numbered security property to its test (F12).
- **Breaking:** `Principals\PrincipalCreated` and
  `Principals\PrincipalDeactivated` are now `Events\PrincipalCreatedEvent`
  and `Events\PrincipalDeactivatedEvent` (fleet convention F5). Same
  properties and dispatch rules.

### Security

- `SuperAdminGuard` is bound scoped, like the resolver it holds. As a
  singleton it kept the first scope's resolver in an Octane worker or a
  queue worker, so a cached super-admin verdict could outlive a demotion in
  `isProtectedFrom()` and `canManageSuperAdmins()`.
- Boot fails when the group member model (`access.group_member_model`, else
  `auth.providers.users.model`) uses a connection other than the default
  one, where the group tables are read. Before, every group silently
  granted nothing to its members.
- Under Octane, `GateBefore` and the package's listeners use the container
  of the current request, so a role change or `forget()` reaches the
  resolver the request reads (#69). `GateBefore` takes no constructor
  argument any more.
- Product policies can use `EffectivePermissionResolver::isActorSuperAdmin()`
  to deny super-admin authority to API actors. `SuperAdminGuard` now applies
  this check when protecting super-admin accounts. See `UPGRADING.md`.
- The AC9 scanner reports role-only super-admin checks in policies.
- `EnsureUserHasPermission`, `AuthorizesWithPermission` and
  `PrincipalCeiling::allows()` now give an API key owned by a super-admin
  the vocabulary within its scopes (before: nothing), for every API actor
  with an owner. The Gate bypass and any permission outside the vocabulary
  stay out for a super-admin owner, even one assigned to them; a demoted owner's keys lose the grant on the next
  request. The AC9 scanner watches `isWithinOwnerCeiling()` too and rejects
  it in Policies, where it would ignore the credential's scopes.
  `ExclusiveSuperAdminRoleRule` compares names case-insensitively and
  rejects entries that are not role names.

## [0.1.0-beta.2] - 2026-11-26

Fixes group roles, which counted for nobody in `0.1.0-beta.1`, and makes
group membership a declared rule. Public APIs may still change in any 0.x
minor.

### Upgrade notes

Behaviour changes that can affect a product (details in `UPGRADING.md`):

- Group roles count only for exactly the member model class on the default
  connection: a product with single-table inheritance configures the
  subclass it authenticates, and a non-Eloquent member gets none.
- Boot fails when a database connection reports a name other than its key,
  or has a dot in its key.
- A database migrated with `0.1.0-beta.1` adds the `principals.created_by`
  index (or runs `migrate:fresh`).

### Security

- Group membership counts only for exactly the configured member model
  class on exactly the default connection name, compared as declared. A
  subclass, a user of another connection and a non-Eloquent user (such as
  `GenericUser`, which two database auth providers can both return) get no
  group roles.
- Boot fails when a database connection reports a name other than its key
  (`AccessBootChecks::assertConnectionNamesMatchTheirKeys()`): a `name`
  option at the top level, in a read, write or direct variant, or in its
  URL's query (a `Stringable` URL included), or a `name` nested anywhere
  else (a connection inside another), including the query of a `url` at
  any depth. The check guards against configuration mistakes; the database
  configuration itself is trusted. Dotted connection keys fail too:
  Laravel resolves a dotted name inside another connection. Eloquent
  stamps that name on the models it loads, so a second database could
  otherwise pass its users off as the default connection's.

### Fixed

- `principals.created_by` has an index: PostgreSQL and SQLite do not create
  one for a foreign key, so a user deletion scanned `principals`. A new test
  requires an index on every foreign key of the package tables, on all four
  engines.
- `EloquentGroupRoleSource` gave no group roles to a user loaded from the
  database: it compared the user's connection name (set on a loaded model)
  with a new member model's (null for the default connection), so every real
  user failed the member check and group roles, permissions and the
  super-admin group counted for nobody in `0.1.0-beta.1` (fail-closed). It
  now treats a null connection name as the default connection's, and
  admits only users of the connection the group tables are read from: a
  user of another database with a matching id no longer gets that
  database's memberships.
- The resolver's principal identity and cache key include the resolved
  connection name, so users of two databases with the same class and id are
  different principals (`isSamePrincipal()`, cached roles and super-admin
  verdicts). The connection name and the morph class are kept apart as a
  JSON pair, so a `|` in either cannot make two principals equal. The
  cached results and super-admin verdicts are also kept per exact class,
  so a morph sibling never reuses a group grant admitted for another class.

### Documentation

- `docs/adoption.md` takes in the non-blocking notes of the independent
  reviews: instance principal types, `isActive()` versus the owner ceiling,
  group-name uniqueness when externa adds organisations, and the columns
  `AssertsRolesSchema` leaves unset. It also states the multi-database
  invariants behind the group member check.

## [0.1.0-beta.1] - 2026-11-25

First tagged pre-release. Public APIs may still change in any 0.x minor.

### Upgrade notes

This is the first version, so there is nothing to upgrade from; these are the
first-install requirements (details in `docs/adoption.md` and `UPGRADING.md`):

- `composer require qiick/laravel-access`, `php artisan vendor:publish
  --tag=access-config`, then `php artisan migrate` (group tables and
  `principals`; switch either set off with `access.migrations.groups` /
  `access.migrations.principals`).
- Bind `RoleCatalog`, `TwoFactorPolicy`, `TwoFactorResponder` and
  `AuthorizationResponder`; set `permission.register_permission_check_method`
  to `false` and `permission.events_enabled` to `true`. Boot fails otherwise.
- Classify every guard: boot fails unless each guard in `auth.guards` is in
  `access.web_guards` (`ACCESS_WEB_GUARDS`, default `web`) or
  `access.api_guards` (`ACCESS_API_GUARDS`). Apps with Laravel Sanctum set
  `ACCESS_API_GUARDS=sanctum`; every `auth:sanctum` request, a first-party
  SPA's cookie requests included, is then an API actor, so SPA routes use
  `auth:web`. A custom session guard (a Filament panel guard, for example)
  goes in `ACCESS_WEB_GUARDS`.
- Products with organisations set `access.principals.organisation_required`
  (and any `instance_types`) **before** migrating, and add their own restrict
  foreign key from `principals.organisation_id` to their organisations table.
- `principals.user_id` is `ON DELETE RESTRICT`: route every user deletion
  through `PrincipalDirectory::eraseUser($user, fn ($user) =>
  $user->forceDelete())`.

### Fixed

- Group names are unique per organisation instead of globally (AC-a): the
  group migration adds a stored generated `user_groups.organisation_key`
  (the organisation id, or `''` without one) with a unique index on
  (`organisation_key`, `name`), so two organisations can share a name while
  two organisation-less groups still cannot. `AssertsGroupTablesSchema`
  checks that index, or a global unique `name` in products without
  organisations, and proves the organisation-less refusal with a rolled-back
  insert.

- `PrincipalCreated` is dispatched after the surrounding transaction commits
  (`ShouldDispatchAfterCommit`), as `PrincipalDeactivated` already was, so a
  rolled-back creation never reaches a listener (AC-c).

- With `access.principals.model` set to a subclass on its own connection,
  `PrincipalDirectory::deactivate()` runs its cascade in a transaction on
  that connection (it used the default one), and `UserDeletionGuard` checks
  that model's table on that connection, ignoring its global scopes (it
  checked `principals` on the default one). The guard now refuses an
  invalid `access.principals.model` with a `LogicException`, as the
  directory does, instead of skipping it.

### Security

- On HTTP, any default guard outside `access.web_guards` is an API actor,
  listed in `access.api_guards` or not, so a guard added after boot (which the
  boot check cannot see) gets no super-admin pass from `GateBefore`.
- The super-admin role's own permissions are excluded by an exact name
  comparison for group roles too, as for direct roles: a SQL `!=` followed the
  collation and also dropped look-alikes such as `Super-Admin` on MySQL /
  MariaDB.
- A team-local Spatie role named `super-admin` (`roles.organisation_id` set)
  no longer mints an instance super-admin: the C30 read counts only global
  roles, directly and through instance groups, and the package refuses to save
  a team-local role with the reserved name (`ReservedRoleNameGuard`).
- `EloquentGroupRoleSource` gives group roles only to models on the table and
  connection of `access.group_member_model` (default
  `auth.providers.users.model`), so another guard's principal sharing an id,
  including a subclass with its own table, no longer inherits them.
- The resolver keys its cache and identity by Spatie principal (morph class +
  id), so a role event on a model sharing the morph class clears the entry,
  and `GateBefore` compares principals the same way
  (`EffectivePermissionResolver::isSamePrincipal()`).

### Changed

- The resolver reads role ids through the role model's own key (qualified in
  joins), not a hard-coded `id`. `access.web_guards` reads
  `ACCESS_WEB_GUARDS` (comma-separated, default `web`).
- The super-admin verdict is cached per principal (no team key) and cleared
  by `forget()` / `flush()`; a super-admin's `roleNamesFor()` lists the
  current team's roles plus the super-admin role, never another
  organisation's.
- `SpatieTeamContext` requires its resolver-flush closure.
- The `register_permission_check_method` boot error names the type it got.

### Added

- `PrincipalCeiling::allows($principalId, $permission)` (design §15.4): the
  owner ceiling behind an API key. The principal and its owner chain must be
  active, the nearest `user` principal of the chain in the same organisation,
  and that user must hold the permission there, read fresh and never through
  super-admin; the team is switched for the check and always restored.
  Unowned services get `false`, and so does any declared instance type,
  refused by its type anywhere in the chain whatever its row says.
  `PrincipalDirectory::activeOwnerChain()` returns the active chain.

- `Testing\AssertsRolesSchema` (A4): asserts the product-owned columns on
  Spatie's `roles` table, `public_id` (not null, unique) everywhere and the
  optional `is_system`, `is_assignable`, `description` and `metadata` where
  a product has them, with the flag defaults proved by a rolled-back insert.

- Reference docs for 1.0: `docs/reference-schema.md` (the Spatie columns
  products own, A4, and the audit property shape, A5) and, in
  `docs/reference-contracts.md`, the public classes, config keys,
  environment variables, events, exceptions and migrations. Every class in
  `src/` is now tagged `@api` or `@internal`; `UPGRADING.md` states the
  deprecation policy; the README threat model covers principals.

- Externa compatibility switches (design §9.2 step 6 / §9.4, removed in v2):
  `access.use_package_gate` chooses whether `GateBefore` or the product's
  `LegacyGateBefore` decides, still as the single `Gate::before` (AC1), and
  `access.gate_shadow` runs the other one too and logs disagreements without
  user data or secrets (`access.gate_shadow_log_channel`). Boot fails on a
  non-boolean switch or a missing legacy binding.

- `principals` table (design §15): package migration
  `create_principals_table` with UUID ids, a restrict user link (erasure is a
  job), owner and creator links that survive deletion, a stored generated
  `organisation_key` behind UNIQUE (`organisation_key`, `user_id`) so one
  principal per user and organisation holds on every engine, and, when
  `access.principals.organisation_required` is true, an organisation CHECK
  (triggers on SQLite) with singleton `access.principals.instance_types` that
  have neither organisation nor user, declaratively on all four engines.
  `AccessSchema::ensureConstraints()` recreates those rules (and the
  user_groups instance rule) after a product migration rebuilds the table on
  SQLite; the provider calls it after every `migrate` run. `access.migrations.load` splits into `access.migrations.groups` and
  `access.migrations.principals`; boot fails while the old key is set.
- `PrincipalDirectory` (design §15.4) with `Principal` (UUID v7 model,
  owner/owned/user relations, `active()` and `forOrganisation()` scopes),
  `DeactivationReason`, and the `PrincipalCreated` / `PrincipalDeactivated`
  events: idempotent membership principals that refuse erased tombstones,
  service and agent accounts within the configured types and an owner chain
  of at most eight, race-safe instance singletons, transactional cascading
  deactivation, and an uncached `isActive()` that walks the owner chain.
  Owners must be active and in the same organisation; organisation ids are
  stored in lower case; only `offboarded` principals are reactivated and an
  `erased` tombstone is never rewritten; `eraseUser()` erases and unlinks a
  user's principals and deletes the user in one transaction, and
  `UserDeletionGuard` refuses any other delete of a user with principals
  (`UserHasPrincipalsException`). The model is fully guarded and
  `PrincipalDeactivated` is dispatched after commit.
- `Testing\AssertsPrincipalsSchema` (design §15.6): checks the principals
  columns and proves with rolled-back writes that the database refuses a
  second membership principal (including the NULL-organisation case), the
  deletion of a user who has a principal, the deletion of an organisation that
  has principals, an organisation-less principal when organisations are
  required, and for each declared instance type a principal with a user and a
  second principal, so config and schema cannot drift. It uses the product's
  user and organisation factories, so it runs with the organisation foreign
  key in place, and counts only integrity refusals.

- Test-only conformance helpers (design §2.1 / §13.1): `Testing\ProbeAbility`
  registers the AC2 probe ability (defined as `false`, refuses to register
  outside a unit-test run), and `Testing\DirectPermissionCheckScanner` is the
  AC9 static check: no Gate ability call with a permission in Policies, and no
  direct `hasPermission()` / `hasAssignedPermission()` outside Policies and
  the Inertia share unless `access.direct_checks` in qiick-standards.json
  lists the site with a reason, a decision and a `review_by` that has not
  passed. It reads PHP tokens, resolves names through namespaces and imports,
  ignores comments and strings, fails closed on dynamically built calls and
  `Gate::` macros in Policies, treats class attributes as part of their class,
  resolves trait aliases of watched methods, and exempts only the configured
  Inertia middleware's `share()`. `ProbeAbility` also needs
  `ProbeAbility::enable()` from the test suite.

- `EnsureUserHasPermission` route middleware (`permission:<value>`, alias
  registered by the product) and `AuthorizesWithPermission` FormRequest trait
  (design §6), sharing one decision and the product `AuthorizationResponder`
  body. API actors pass only with credential scopes (new optional
  `ApiActorScopeCheck` contract) ∩ the owner's currently assigned permissions
  (`EffectivePermissionResolver::hasAssignedPermission(..., fresh: true)`),
  never through super-admin (neither the vocabulary grant nor permissions on
  the super-admin role), and are denied when no scope check is bound.
  `permission:a,b` requires every listed permission. Web actors pass only on
  an `access.web_guards` guard and as the bound actor's user; boot fails when
  a guard in `auth.guards` is in neither `web_guards` nor `api_guards`.
  Both are per-class mutation targets.

- Group schema: nullable `user_groups.organisation_id`, `is_instance`, and an
  XOR constraint (`is_instance` true only with `organisation_id` NULL) on the
  package `create_user_groups` migration (AC17 / C75; SQLite triggers, SQL
  CHECK on MySQL / MariaDB / PostgreSQL). `GroupRoleSource::instanceRoleIdsFor`
  drives super-admin via groups; `roleIdsFor` scopes organisation groups to
  `TeamContext`. Adoption docs: SQLite does not honour `FOR UPDATE` (use MySQL,
  MariaDB or PostgreSQL in production); demotion paths outside
  `SuperAdminGuard` remain a product checklist item.
- `EnsureTwoFactorIsEnabled` middleware (design §5 / AC10): enrolment gate via
  `TwoFactorPolicy` / `TwoFactorResponder`, exempt-route wildcards (R9), API
  actors pass through. `SuperAdminGuard` + `ActiveUsers` (completeness A7):
  who may manage super-admins, protected targets, and
  `wouldLeaveNoActiveSuperAdmin()` with `FOR UPDATE` locks on active users
  and a cache/relation-free recount so concurrent demotions cannot leave
  zero super-admins. Resolver `isDirectSuperAdmin()` ignores the Spatie
  team filter for break-glass building blocks in products / laravel-oidc
  (P6 / Q3 / R7).
- `GateBefore` (single `Gate::before`: API actors never get super-admin /
  permission grants; Policy arguments abstain) and scoped
  `EffectivePermissionResolver` (direct ∪ group roles/permissions, C30
  team-filter bypass for super-admin that unsets the `roles` relation before
  and after the unfiltered read, so neither a team-filtered nor an unfiltered
  relation leaks between teams, process-local cache with request/job /
  Spatie event clears). Boot refuses any
  `permission.register_permission_check_method` other than boolean `false`
  (Spatie enables its own callback for every truthy value),
  `permission.events_enabled !== true`, and missing
  `RoleCatalog` / 2FA / `AuthorizationResponder` bindings (R4, A1, AC12).
  `GateBefore` resolves scoped deps per invoke (no cross-request resolver
  leak), abstains on bound-context / Gate user identity mismatch (type and
  identifier; the resolver cache is keyed by both too), and
  `RequestHandled` clears `AccessContext`. Under Spatie teams,
  `permissionsFor` / `roleNamesFor` agree with `isSuperAdmin` (C30).
- Actor runtime: scoped `AccessContext`, `ContainerActorResolver` (bound as
  `ActorResolver`), `CarriesActorContext` job middleware, `ActorPayloadStamper`
  for queue payload carry (sync connection nests; async replaces), Octane /
  scoped clears (no request-start middleware that would wipe outer actors on
  sub-requests), guard-signal ignored outside HTTP unless
  `access.trust_api_guard_in_console` /
  `Qiick\Access\Testing\TrustApiGuardInConsole` is enabled for product tests,
  and `Queue::createPayloadUsing` hooks left intact for other packages.
- Package-default adapters: `NoTeamContext`, `EloquentGroupRoleSource` (soft-deleted
  groups and expired memberships excluded; instance / org / legacy scoping;
  `instanceRoleIdsFor` for super-admin; fixed table names; Octane-safe
  connection resolve), `SpatiePermissionVocabulary` (from `access.permission_enum`),
  and `SpatieTeamContext` (`switchTo()` unsets the actor user's `roles` /
  `permissions` relations and keeps the bound `AccessContext` actor, flushes
  the package resolver cache through the provider-wired binding, and the
  resolver ignores `roles` / `permissions` relations loaded under another team).
  `SpatieTeamQueueBoundary` isolates Spatie team ids on async workers and
  restores the request team after sync-connection jobs.
- Package migrations for fixed `user_groups` / `user_group_user` /
  `user_group_role` (`public_id`, `metadata`, membership `expires_at`,
  nullable `organisation_id`, `is_instance` with XOR CHECK), gated by
  `access.migrations.load` (default true); optional `access.users_table`;
  `AssertsGroupTablesSchema` (AC17 / C75) and `AssertsSpatieTeamSchema` (A3).
- Contracts (`@api`): `ActorKind`, `ActorContext`, `ActorResolver`,
  `PermissionVocabulary`, `RoleCatalog`, `GroupRoleSource` (`roleIdsFor` +
  `instanceRoleIdsFor`), `TeamContext`, `TwoFactorPolicy`, `TwoFactorResponder`,
  `AuthorizationResponder`.
- Package scaffold: auto-discovered `AccessServiceProvider`, publishable
  `config/access.php` (tag `access-config`), Pest + Testbench, Pint, PHPStan
  level max, qiick standards pack pinned to app-ui `v0.12.0`
  (`f613af9febfce3b6d7f7f41785e9845a610080c7`), CI matrix (PHP 8.3/8.4/8.5 ×
  Laravel 12/13 × lowest/stable) with `composer validate --strict`,
  `composer audit`, SHA-pinned Actions, database smoke cells (SQLite / MySQL /
  MariaDB / PostgreSQL), drift-check + PR-title reusable workflows, and README
  header banners.

### Documentation

- Dependency register `docs/dependencies.md`: one row per runtime
  `composer.json` `require` entry with constraint rationale, usage,
  maintainer, license, known risk and an in-package exit plan.

[Unreleased]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.15...HEAD
[1.0.0-rc.15]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.14...v1.0.0-rc.15
[1.0.0-rc.14]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.13...v1.0.0-rc.14
[1.0.0-rc.13]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.12...v1.0.0-rc.13
[1.0.0-rc.12]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.11...v1.0.0-rc.12
[1.0.0-rc.11]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.10...v1.0.0-rc.11
[1.0.0-rc.10]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.9...v1.0.0-rc.10
[1.0.0-rc.9]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.8...v1.0.0-rc.9
[1.0.0-rc.8]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.7...v1.0.0-rc.8
[1.0.0-rc.7]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.6...v1.0.0-rc.7
[1.0.0-rc.6]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.5...v1.0.0-rc.6
[1.0.0-rc.5]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.4...v1.0.0-rc.5
[1.0.0-rc.4]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.3...v1.0.0-rc.4
[1.0.0-rc.3]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.2...v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/qiick-io/laravel-access/compare/v1.0.0-rc.1...v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/qiick-io/laravel-access/compare/v0.1.0-beta.3...v1.0.0-rc.1
[0.1.0-beta.3]: https://github.com/qiick-io/laravel-access/compare/v0.1.0-beta.2...v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/qiick-io/laravel-access/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/qiick-io/laravel-access/releases/tag/v0.1.0-beta.1
