<?php

declare(strict_types=1);
use Qiick\Access\Principals\Principal;

/*
 * Package defaults for qiick/laravel-access. Products publish this file and bind
 * the required contracts (RoleCatalogContract, TwoFactorPolicyContract, TwoFactorResponderContract,
 * AuthorizationResponderContract). See docs/reference-contracts.md.
 *
 * Spatie's `permission.register_permission_check_method` must be false; the
 * package provider fails at boot otherwise.
 */

return [

    /*
    |--------------------------------------------------------------------------
    | API guards
    |--------------------------------------------------------------------------
    |
    | Guard names that mark the current actor as an API actor when that guard
    | is the default. Either this signal or a bound ActorContextData of kind
    | ApiKey / OAuthGrant / PublicApi wins. Leave empty when the
    | product never calls Auth::shouldUse() for keys (externa REST).
    |
    */

    'api_guards' => array_values(array_filter(array_map(
        static fn (string $guard): string => trim($guard),
        explode(',', (string) env('ACCESS_API_GUARDS', '')),
    ), static fn (string $guard): bool => $guard !== '')),

    /*
    |--------------------------------------------------------------------------
    | Web guards
    |--------------------------------------------------------------------------
    |
    | Guard names of interactive web sessions. Every guard in auth.guards must
    | be listed here or in api_guards, or boot fails: a token guard classified
    | as neither would otherwise take the web path and reach the super-admin
    | grant. EnsureUserHasPermissionMiddleware denies users of any other guard. Add a
    | product's own session guard here (for example Filament's panel guard),
    | comma-separated in ACCESS_WEB_GUARDS.
    |
    */

    'web_guards' => array_values(array_filter(array_map(
        static fn (string $guard): string => trim($guard),
        explode(',', (string) env('ACCESS_WEB_GUARDS', 'web')),
    ), static fn (string $guard): bool => $guard !== '')),

    /*
    |--------------------------------------------------------------------------
    | Trust API guard in console (testing only)
    |--------------------------------------------------------------------------
    |
    | Under PHPUnit, runningInConsole() is always true, so the API-guard signal
    | is ignored by default (jobs/commands stay unattended). Product feature
    | tests that need the guard path must enable this via
    | Qiick\Access\Testing\TrustApiGuardInConsole::enable() and disable() in
    | tearDown. ContainerActorResolver honours the flag only when
    | app()->environment('testing') is true — never a production lever.
    |
    */

    'trust_api_guard_in_console' => false,

    /*
    |--------------------------------------------------------------------------
    | Permission vocabulary
    |--------------------------------------------------------------------------
    |
    | Fully-qualified backed-enum class that lists every permission name.
    | SpatiePermissionVocabulary reads it when the product binds that default.
    |
    */

    'permission_enum' => env('ACCESS_PERMISSION_ENUM'),

    /*
    |--------------------------------------------------------------------------
    | Package migrations
    |--------------------------------------------------------------------------
    |
    | Each switch loads one set of package migrations (default true). The
    | sets are independent, so there is no single `load` switch (see
    | docs/decisions/2026-11-29-migration-switches.md). An app that publishes
    | a set (`--tag=access-migrations`) turns that set's switch off, so it
    | does not run twice. Turning `principals` off also turns off the guard
    | that refuses to delete a user who still holds principals: keep it on
    | unless the app owns that table and guards deletion itself.
    | - groups: the fixed group tables (user_groups / user_group_user /
    |   user_group_role). externa 1.x sets it to false and adopts the same
    |   table shape through its own additive migration;
    | - principals: the principals table. Off also turns off the guard that
    |   refuses to delete a user who still holds principals;
    | - locks: the access_locks table, the mutex every super-admin write
    |   takes. SuperAdminGuard and ExclusiveSuperAdmin::write() need it on the
    |   users' connection: an app that turns this off creates it itself.
    |
    */

    'migrations' => [
        'groups' => true,
        'principals' => true,
        'locks' => true,
    ],

    // Product resource types always enforce their perimeter after activation.
    'resource_grants' => [
        'enabled' => false,
        'migrations' => true,
        'prune_days' => 365,
        'schedule' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Principals
    |--------------------------------------------------------------------------
    |
    | - model: the principal model; products may extend it and point here.
    | - types: every principal type the product uses; products append their
    |   own (and any instance types).
    |
    | organisation_required and instance_types are read when the principals
    | migration runs; changing them later changes nothing in the database.
    |
    | - organisation_required: true in products with organisations. Adds a
    |   CHECK: every principal needs an organisation, except the
    |   instance_types, which must have none (and no user where the engine
    |   allows that CHECK), and are singletons per type.
    | - instance_types: lower-case type names allowed at instance level, such
    |   as an instance service account. Each one needs a decision note.
    |
    */

    'principals' => [
        'model' => Principal::class,
        'types' => ['user', 'service', 'agent', 'ceiling'],
        'organisation_required' => false,
        'instance_types' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Users table for group membership FK
    |--------------------------------------------------------------------------
    |
    | Optional override for user_group_user.user_id → users. When null, the
    | package migration reads the table from auth.providers.users.model
    | (Eloquent getTable()), falling back to "users".
    |
    */

    'users_table' => null,

    /*
    |--------------------------------------------------------------------------
    | Group member model
    |--------------------------------------------------------------------------
    |
    | The Eloquent class whose ids user_group_user.user_id holds. Only users
    | of exactly this class on the default connection get group roles (not
    | its subclasses), so another guard's principal with the same id never
    | inherits them. Null uses auth.providers.users.model.
    |
    */

    'group_member_model' => null,

    /*
    |--------------------------------------------------------------------------
    | Two-factor exemption routes
    |--------------------------------------------------------------------------
    |
    | Named routes skipped by EnsureTwoFactorIsEnabledMiddleware. This is the only grace.
    | Products may append; they should not remove the defaults
    | without a dated decision.
    |
    */

    'two_factor' => [
        'exempt_route_names' => [
            'logout',
            'security.*',
            'two-factor.*',
            'passkey.*',
            'password.confirm*',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Passwords (NIST SP 800-63B-4)
    |--------------------------------------------------------------------------
    |
    | The rule the package registers as Password::defaults(). policy is
    | strong (15 characters, the default), medium (12) or weak (8, only with
    | MFA enforced). No composition rules; the local blocklist always applies.
    | breach_check turns on the Have I Been Pwned k-anonymity range check: the
    | first five characters of the SHA-1 hash leave the server. mfa_required
    | declares that every password sign-in also needs a second factor, which
    | medium and weak require; boot fails without it. No env var: a product
    | with an administrator setting maps it through PasswordPolicyService::rule()
    | (see README).
    |
    | context_words are the product's own words a password may not be built
    | from (NIST SP 800-63B-4 context-specific words), next to app.name and
    | the account's email local part, name and username. Matching ignores
    | case, separators, inserted digits and common letter substitutions;
    | words under four letters are skipped. The product sets the list here.
    |
    */

    'passwords' => [
        'policy' => 'strong',
        'breach_check' => false,
        'mfa_required' => false,
        'context_words' => ['qiick'],
    ],

];
