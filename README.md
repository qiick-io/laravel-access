<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/header-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/header-light.svg">
    <img alt="laravel-access: Authorization core for Laravel products" src=".github/assets/header-light.svg" width="100%">
  </picture>
</p>

# qiick/laravel-access

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/qiick-io/laravel-access/badge)](https://scorecard.dev/viewer/?uri=github.com/qiick-io/laravel-access)
[![Packagist](https://img.shields.io/packagist/v/qiick/laravel-access?include_prereleases)](https://packagist.org/packages/qiick/laravel-access)

PHPStan at `max` and the existing CI checks cover PHP. CodeQL covers GitHub Actions and JavaScript/TypeScript.


Shared authorization core for qiick Laravel products: Gate::before, effective permissions, actor context, and enforced 2FA.

## What it is / who it is for / not for

**What it is.** One `Gate::before`, the effective-permission resolver (direct ∪ group roles, soft-deleted groups excluded), a typed actor context so API actors never get the super-admin pass, enforced 2FA middleware, `EnsureUserHasPermissionMiddleware` and the `AuthorizesWithPermissionTrait` FormRequest trait.

**Who it is for.** qiick Laravel 12–13 products that need one authorization core shared by the web UI, REST, MCP and CLI.

**Who it is not for.** Not an ACL admin UI and not a standalone replacement for `spatie/laravel-permission`. Apps that only need Laravel's default `Gate` without fleet actor context or 2FA enforcement should not take this package.

Part of the qiick fleet.

## Status

This package is a 1.0 release candidate. The `1.0.0-rc.1` tag froze the
published package migrations and established the [public API](./docs/public-api.md).
See [CHANGELOG.md](./CHANGELOG.md) and [UPGRADING.md](./UPGRADING.md)
before updating.

## Requirements

- PHP `^8.4` with Argon2id (`PASSWORD_ARGON2ID`, from libargon2 or libsodium)
- Illuminate auth / contracts / database / hashing / http / support `^12.0 \|\| ^13.0`, validation `^12.6 \|\| ^13.0`
  (never `laravel/framework`)
- `spatie/laravel-permission` `^8.0`
- A database: SQLite, PostgreSQL, MySQL 8 or MariaDB 10.11 or later. CI tests
  SQLite, PostgreSQL 17, MySQL 8.4 and MariaDB 10.11 LTS and 11.4 LTS. CI pulls its database and PHP images through mirror.gcr.io.

## Install

The package refuses to boot until its settings and bindings are in place, and
no Artisan command runs before that. Follow this order.

1. Install without the Composer scripts, which would boot the application, and
   copy both config files by hand:

   ```bash
   composer require qiick/laravel-access:^1.0@rc --no-scripts
   cp vendor/spatie/laravel-permission/config/permission.php config/permission.php
   cp vendor/qiick/laravel-access/config/access.php config/access.php
   ```

2. In `config/permission.php`, set `register_permission_check_method` to `false`
   and `events_enabled` to `true`. In `config/access.php`, set `permission_enum`
   to your permission enum, a string-backed enum with one case per permission.
3. Write one class for each of the four contracts below and bind them in the
   `register()` method of a service provider. Their duties are in
   [docs/reference-contracts.md](./docs/reference-contracts.md).

   ```php
   $this->app->bind(RoleCatalogContract::class, RoleCatalogService::class);
   $this->app->bind(TwoFactorPolicyContract::class, TwoFactorPolicyService::class);
   $this->app->bind(TwoFactorResponderContract::class, TwoFactorResponderService::class);
   $this->app->bind(AuthorizationResponderContract::class, AuthorizationResponderService::class);
   ```

4. Add Spatie's `HasRoles` trait to the user model.
5. Discover the package, and publish Spatie's migration with the package's tag:

   ```bash
   php artisan package:discover
   php artisan vendor:publish --tag=access-permission-migrations
   ```

   Spatie's own tag dates the file today. It would then run after the group
   tables, which need the roles table, and `migrate` would stop on MySQL,
   MariaDB and PostgreSQL. Do not use `vendor:publish --all` here: it runs
   Spatie's tag. If you did, rename the file to
   `2026_11_22_000000_create_permission_tables.php`.
6. Create the tables and check the installation:

   ```bash
   php artisan migrate
   php artisan access:check
   ```

For Spatie teams (organisations), also do this between steps 5 and 6: set
`teams` to `true` and `column_names.team_foreign_key` to `organisation_id` in
`config/permission.php`, bind `TeamContextContract` to `SpatieTeamContext`, and
change the three `unsignedBigInteger` team columns in the published migration
to `uuid`.

Call `AccessContext::enter()` after verifying a credential. See
[docs/adoption.md](./docs/adoption.md).

Products can replace the default principal directory by binding
`Qiick\Access\Contracts\PrincipalDirectoryContract` in the container.

Run `php artisan access:check` after every migration and before serving
traffic. Use it as a deploy gate.

In an application with Laravel Boost, run `php artisan boost:install` and select the package when prompted to install its [guidelines](resources/boost/guidelines/core.blade.php) and [skill](resources/boost/skills/qiick-access-add-permission/SKILL.md).

### First instance super-admin

For group-backed installations, resolve `BootstrapInstanceSuperAdminAction`
from the container. Call `execute($user)` after verifying the product's
one-time setup claim or from an operator-controlled installer, before signing
in the new administrator. Seed the reserved global role for the user's guard
first and pass the persisted, active account. Close setup after the
transaction commits. Listen for `InstanceSuperAdminBootstrappedEvent` to record
the grant in the product audit log. See the [bootstrap contract](docs/public-api.md#first-instance-super-admin).

## Configuration

The package reads `config/access.php`. Copy it by hand during the install (step 1), or publish it later with
`php artisan vendor:publish --tag=access-config`. The boot checks refuse an invalid `access.*` value, and
`php artisan access:check` reports it. The keys every product reviews:

| Key | Default | Meaning |
| --- | --- | --- |
| `permission_enum` | `null` | The product's string-backed permission enum |
| `web_guards` | `['web']` | Interactive session guards |
| `api_guards` | `[]` | Guards whose users are API actors; every guard in `auth.guards` must be in one of the two lists |
| `migrations.groups`, `migrations.principals`, `migrations.locks` | `true` | Load the package's group, principals and `access_locks` migrations; turn one off only when the product owns that schema |
| `principals.organisation_required` | `false` | Require an organisation on every principal; read when the principals migration runs |
| `two_factor.exempt_route_names` | `logout`, `security.*`, `two-factor.*`, `passkey.*`, `password.confirm*` | Routes the 2FA middleware skips; append, do not remove |
| `passwords.policy` | `strong` | Password rule: `strong` (15), `medium` (12) or `weak` (8); `medium` and `weak` need `passwords.mfa_required` |
| `resource_grants.enabled` | `false` | Turn on resource grants (see [Resource grant retention](#resource-grant-retention)) |
| `step_up.enabled` | `false` | Turn on step-up identity confirmation (see [Step-up identity confirmation](#step-up-identity-confirmation)) |

Every key, its default and its meaning are in the [config key table](./docs/public-api.md#config-keys).
The keys are public API: renaming or removing one is a breaking change.

## Step-up identity confirmation

Products can opt in to fresh identity confirmation for protected browser pages
and sensitive actions. The product supplies its action policy, authenticator
and audit integrations. Use the [step-up integration guide](docs/step-up.md)
to wire those bindings and configure assurance for linked identity providers.
Products that let users replace a lost factor can opt in through
[`StepUpFactorRecoveryContract`](docs/public-api.md#step-up-confirmation).
Product tests can use [`Testing\StepUpFixtureService`](docs/public-api.md#step-up-test-fixtures)
to seed and inspect authenticator lockout counters, arrange local confirmation
and check whether a browser session was invalidated. Resolve it from the
container in a Laravel test with the step-up state migration applied.

Actions using `StrongOrPasswordOnly`, including local password changes, email
changes and account deletion, require strong confirmation when the user signs
in again through a linked provider. This applies to every linked account,
including accounts with a local password. The provider must supply validated
`amr` containing `mfa` or `hwk`, or a validated `acr` that exactly matches a
configured MFA level for the issuer. An account with a usable local password
and neither an enrolled passkey nor confirmed TOTP can confirm these actions
with a fresh, single-use local password proof.

## Passwords

The package owns the fleet password policy (NIST SP 800-63B-4) and the
password hash, so no product keeps its own copy.

- **Rule.** The provider registers `Password::defaults()` with
  `PasswordPolicyService::rule()`: a minimum length only (15 characters by
  default), a maximum of 128, no composition rules,
  no password of whitespace alone,
  the shipped blocklist of common and breached passwords
  (`CommonPasswordRule`, no network) and the context-specific words
  (`ContextSpecificPasswordRule`). There is no forced rotation.
- **Context-specific words.** A password that is a disguised `app.name`, a
  word in `access.passwords.context_words` (`['qiick']` by default; the
  product sets its own names and role words there, no env var), or the
  account's email address, its local part, name or username (whole, or one of its first
  four parts) is refused. The whole password is compared: after NFKC
  normalisation and case folding, its letters must spell exactly the word,
  once or repeated, and every other character must be a separator, digit or symbol anywhere,
  or a substitution for the next letter (`4`/`@` for a, `3` for e,
  `1`/`!` for i or l, `0` for o, `5`/`$` for s, `7` for t). In a
  password without any letter, a digit inside the word is no decoration, so
  random digits do not match a short name by chance. So
  `5U-p3r9@DM!n#2026` matches `superadmin`, but `Willow-copper-orbit` does
  not match `will`. Words under four letters are skipped. An account word
  over 64 letters is skipped (never cut), a raw account value over 255 bytes
  is ignored, and passwords over 256 characters are not compared: the
  package's 128-character maximum refuses them, so a product that raises
  `Password::max()` above 256 leaves longer passwords uncompared. The account is the signed-in user plus the
  validated data (`email`, `name`, `username`), which covers registration and
  the user's own password change. A reset, an admin edit and provisioning set
  another account's password, so they use
  `PasswordPolicyService::forAccount($owner)` (the user the reset broker
  resolved, the edited user) in place of `Password::defaults()`, or
  `validatedHash($plaintext, $owner)`. With an explicit owner only the
  owner's attributes count, never other fields of the request, and each call
  returns a new rule, so a registered `Password` instance is never changed. A product whose app name is an
  administrator setting passes it as the fourth argument of `rule()`.
- **Policies.** `access.passwords.policy` is `strong` (15, the default),
  `medium` (12) or `weak` (8). NIST allows fewer than 15 characters only when
  the password is never the only factor, so `medium` and `weak` need
  `access.passwords.mfa_required` set to `true`: boot fails without it, and
  `rule()` throws for those policies when the product passes `$isMfaRequired`
  false. Set it, or pass `true`, only when the password sign-in path itself
  always challenges a second factor (TOTP or passkey) for every account. A
  setting that only asks users to enrol, or accepts an enrolled passkey
  without challenging it at password sign-in, does not qualify.
  Boot also fails on an unknown policy and on a switch that is not a boolean.
- **Have I Been Pwned.** Off by default. `access.passwords.breach_check`
  turns on the k-anonymity range check: the first five characters of the
  password's SHA-1 hash go to `api.pwnedpasswords.com` with padding, with a
  three-second timeout; an outage accepts the password and logs the status
  only. A product that has administrator settings registers the rule again
  in its own provider, which boots after the package, with values it owns:

  ```php
  Password::defaults(fn (): Password => app(PasswordPolicyService::class)->rule(
      PasswordPolicyEnum::from($settings->passwordPolicy()),
      $isBreachCheckEnabled, // the product's opt-in setting, false by default
      $isSecondFactorChallengedAtEveryPasswordSignIn, // see Policies above
  ));
  ```

- **Every writer validates and hashes.** The rule also refuses a value that is
  shaped like a password hash, because Laravel's `hashed` cast stores such a
  value as it is, skipping the policy. Writers outside a form request
  (seeders, provisioning, console and admin actions) call
  `PasswordPolicyService::validatedHash($plaintext, $owner)`, which validates
  against `forAccount($owner)` and returns an explicit Argon2id hash;
  `$owner` is the account (or `['email' => …, 'name' => …]`) whose password
  is set, never the signed-in user. See
  [UPGRADING.md](./UPGRADING.md#shared-password-policy-and-argon2id) for the
  list of writers each product checks.

- **Messages.** `access::passwords.common` (the blocklist error),
  `access::passwords.context_specific` (a context-specific word),
  `access::passwords.hashed` (a hash-shaped value) and
  `access::passwords.guidance` (`PasswordPolicyService::guidance()`, the hint
  under a new-password field) ship in English, German and Italian. The length
  errors are Laravel's own `validation.min.string` and `validation.max.string`.
- **Hashing.** The provider sets `hashing.driver` to `argon2id` and replaces
  any driver or `Hasher` singleton resolved before it. The costs are
  Laravel's `hashing.argon` defaults: 64 MiB memory, 4 iterations, 1 thread,
  above the OWASP baseline (19 MiB, 2 iterations, 1 thread); a partly
  published `hashing.argon` gets the missing ones from these defaults, never
  from the hasher's bare 1 MiB. Raise them in `config/hashing.php` if sign-in
  latency allows; never lower them below the baseline.
  Argon2id reads the whole password after NFKC normalisation. The package
  counts Unicode code points in the submitted password for length limits.
  Any Unicode is allowed, but invisible characters, such as zero-width
  spaces, do not count towards the minimum. It checks the normalised value against the blocklists. A successful sign-in with a
  raw pre-RC Argon2id hash upgrades it at the configured cost. See the
  [normalisation decision](docs/decisions/2026-12-13-password-normalisation.md).
- **Sign-in timing.** Use `PasswordSignInTimeboxService` around custom
  Fortify password callbacks. Size Laravel's `auth.timebox_duration` for
  the full failed sign-in, including a possible second Argon2id verification.
  See [Password sign-in](docs/adoption.md#password-sign-in).
- **Legacy bcrypt.** The package's `argon2id` driver also verifies bcrypt
  (`$2y$`) hashes, whatever `hashing.argon.verify` says, and reports them as
  needing a rehash, so Laravel's `hashing.rehash_on_login` (on by default)
  replaces each one with Argon2id at the next successful sign-in. Nothing ever
  writes a bcrypt hash: new hashes are Argon2id and the `hashed` cast refuses
  any other algorithm. No other algorithm verifies.
- **The 72-byte boundary.** bcrypt hashed only the first 72 bytes of the
  original and PHP's verifier stops at a NUL byte, so a match on 72 bytes or
  more cannot prove the original had nothing after them. A legacy bcrypt hash
  is therefore accepted only for a submitted password of fewer than 72 bytes
  with no NUL byte; anything else fails. Every accepted legacy match then
  proves the complete original, so both the rehash on sign-in and the forced
  one (`Auth::logoutOtherDevices()`) store the right Argon2id hash. A user
  whose legacy password is 72 bytes or longer resets it through the normal
  password-reset flow.
- **Check.** `access:check` fails without Argon2id support, when
  `hashing.driver` is not `argon2id` or `hashing.rehash_on_login` is off, when
  the effective manager driver or the `Hasher` binding is not the package's
  or writes hashes the `hashed` cast refuses,
  and when an Argon2id hash made with the effective costs cannot be made (no
  Argon2id in PHP, invalid costs), does not verify, or uses costs below the
  OWASP baseline. It runs on the CLI's PHP: check
  the web and queue runtimes run the same build. In production it warns when `Password::defaults()`
  accepts fewer than 15 characters, caps below 64, has composition rules or
  skips the blocklist.

The blocklist is the entries of 8 or more characters of SecLists'
`100k-most-used-passwords-NCSC.txt` (MIT); see
[resources/data/common-passwords.LICENSE](./resources/data/common-passwords.LICENSE).

## Resource grant retention

When resource grants are enabled, Access schedules `access:prune-resource-grants`
daily on one server by default. Share the scheduler cache across hosts. Set
`access.resource_grants.schedule` to `false` to manage the schedule in the host app.
Grants become eligible 365 days after revocation or expiry, as configured by
`access.resource_grants.prune_days`. Preview the count with
`php artisan access:prune-resource-grants --dry-run`.

## Batch permission reads

After selecting the team, call `app(EffectivePermissionResolver::class)->preload($users)`
before running a list of policies or rendering effective roles for those users.
The existing resolver and policy calls then reuse the request's permission facts.
See the [integration guide](docs/adoption.md#batch-permission-reads) for the
supported models and invalidation rules.

## Record IDs

Read record IDs from request input with `Qiick\Access\RecordIdParserService`,
so an authorization check and the write after it see the same IDs. It refuses
what PHP and Laravel would coerce: booleans, floats (also `1.0`), arrays,
null, empty strings, and strings with a sign, padding, a leading zero, a
decimal point or an exponent.

| Kind | Accepted | Read with |
| --- | --- | --- |
| Integer | a positive `int`, or digits `1`–`9` then `0`–`9` within the `int` range | `integer($value): ?int`, `integerList($values, 'user_ids'): list<int>` |
| UUID | the canonical lowercase 8-4-4-4-12 form | `uuid($value): ?string`, `uuidList($values, 'group_ids'): list<string>` |

`integer()` and `uuid()` return `null` for a value that is none. The list
methods throw a `ValidationException` that names the field when it is not a
list (also a keyed array), else its first wrong entry (`user_ids.2`). In a
FormRequest, validate with the same check (`Qiick\Access\Rules\RecordIdRule`):

```php
'user_ids' => ['required', 'list'],
'user_ids.*' => [RecordIdRule::integer()],
'group_id' => [RecordIdRule::uuid()],
```

A wildcard rule alone never runs on a scalar such as `user_ids=5`, so keep
the `list` rule on the parent. The record ID rule is implicit, so an empty
string fails; add `sometimes` for an optional field. Then read the validated
values with the parser and pass those IDs to every check and the write, never
the raw input.

Laravel's global `TrimStrings` middleware trims input before validation, so
`" 1 "` arrives as `"1"`. To refuse padded IDs, exempt every ID field, the
scalar ones and the list entries:
`$middleware->trimStrings(except: ['group_id', 'user_ids.*'])` in
`bootstrap/app.php`.

## Threat model (short)

| Threat | Mitigation |
| --- | --- |
| Super-admin elevation through a key, grant or public door | `Gate::before` step 2 abstains for API actors; Spatie's permission callback off |
| Replayed or concurrent first super-admin setup | The product verifies its setup claim. The bootstrap action requires unattended authority and checks for existing assignments under the shared authority lock. The one-time marker commits with the grant. |
| Future model-less check on an API path | Step 2 unconditional; `permission:` middleware and trait give API actors only scopes ∩ the owner ceiling (assigned permissions, the vocabulary for a super-admin owner), never the Gate bypass, and deny them when no `ApiActorScopeCheckContract` is bound; Policies use the resolver, never `$actor->can(<permission>)` |
| Forged actor kind | Context bound only after verification; resolver never reads request input; either-signal rule |
| Job escaping the key's limits | `CarriesActorContext` job middleware |
| Stale permissions after demotion | `shouldBypassCache` use-time checks, event and lifecycle clears, scoped resolver |
| Soft-deleted group still grants | SQL `whereNull(deleted_at)`; C7 |
| Organisation bleed | Team id in the cache key; `switchTo()` clears; C29 |
| Same-request grant changes | Spatie and package group writes clear the resolver. After direct SQL, bulk model updates or custom store writes, call `EffectivePermissionResolver::forget($user)` for each affected member or `flush()` for a group- or role-wide change. Use a fresh check for live membership checks during long-running jobs. |
| Spatie's team filter seen off by another request | The resolver turns `PermissionRegistrar::$teams` off while it builds one `roles()` relation and restores it in `finally`. On the standard Spatie Eloquent path that window runs no query and cannot yield; one process serves one request or job at a time (PHP-FPM, queue workers, Octane on Swoole, RoadRunner or FrankenPHP). Outside the model: a custom user whose `roles()` is not an Eloquent relation (its role names are then read inside the window), a `roles()` that queries while it is built, Swoole's preemptive coroutine scheduler, or any runtime that serves two requests at once in one process |
| Super-admin overriding a Policy | Step 3 abstains when a Policy exists |
| 2FA skipped | API actors exempt but get no Gate pass; exempt list minimal |
| Missing binding failing open | Boot check |
| Domain logic leaking into the package | Arch test against `App\`; no domain hook |
| A deleted user keeping a principal, or erasure leaving a principal behind | `principals.user_id` is `ON DELETE RESTRICT`. Run `AccessEraser` from the product's erasure orchestrator to erase and unlink principals before deleting the user row. The Eloquent deletion listener raises `UserHasPrincipalsException` on a hard delete while principals are linked. A soft delete keeps the row. |
| A principal owned across organisations, or a deactivated owner still counting | Owners must be active and in the same organisation; `isActive()` walks the owner chain uncached and counts a chain longer than eight (a cycle included) as inactive; deactivation cascades to every owned principal in one transaction and `PrincipalDeactivatedEvent` fires after commit |
| Two principals for one membership, two instance principals of one type, or an organisation-less member | Membership unique index on every engine; with `access.principals.organisation_required`, the instance singleton index and the organisation CHECK (triggers on SQLite); race-safe `forMember()` and `instance()` |
| Principals config drifting from the schema | `Testing\AssertsPrincipalsSchema` proves the refusals on the product's migrated database |
| Supply chain | Pinned Actions, `composer audit`, no lockfile, weekly grouped Dependabot updates into `develop` (Composer and Actions) |

## Documentation

- [Public API](./docs/public-api.md)
- [Security policy](./SECURITY.md) and [supported versions](./SECURITY.md#supported-versions)
- [Security checklist](./docs/security-checklist.md)
- [Dependency register](./docs/dependencies.md)
- [Upgrade guide](./UPGRADING.md)

## Development

```bash
composer update
composer test      # Pest
composer lint      # Pint
composer analyse   # PHPStan level max
```

Every class in `src/` runs mutation per class at MSI ≥ 95 via
`scripts/mutate-per-class.sh` in CI (all classes on push and nightly, the
changed ones on a pull request). The test harness rejects outbound Laravel
HTTP requests and process calls that lack a matching fake.

## License

MIT. See [LICENSE](./LICENSE).
