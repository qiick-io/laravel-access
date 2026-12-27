<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\ConfigurationUrlParser;
use InvalidArgumentException;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\AuthorizationResponderContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Contracts\TwoFactorPolicyContract;
use Qiick\Access\Contracts\TwoFactorResponderContract;
use Qiick\Access\Enums\PasswordPolicyEnum;
use Qiick\Access\Principals\Principal;
use RuntimeException;
use Stringable;

/**
 * Fail-closed boot assertions for the package (AC12). Extracted from
 * AccessServiceProvider so mutation targets cover the checks without mutating
 * the whole provider.
 *
 * @internal
 */
final class AccessBootChecks
{
    public function __construct(
        private readonly Application $app,
    ) {}

    public function assert(): void
    {
        $config = $this->app->make(ConfigRepository::class);

        $this->assertRequiredBindings();
        // Before the value checks: a legacy published config is named as such.
        $this->assertNoLegacyMigrationsSwitch($config);
        $this->assertConfigValues($config);
        $this->assertSpatiePermissionCheckMethodDisabled($config);
        $this->assertSpatieEventsEnabled($config);
        $this->assertEveryGuardClassified($config);
        $this->assertNoLegacyGateSwitches($config);
        $this->assertConnectionNamesMatchTheirKeys($config);
    }

    /**
     * user_group_user.user_id holds ids of the member model's table on the
     * group tables' connection, the default one. A member model on another
     * connection would get no group roles at runtime (EloquentGroupRoleSource
     * fails closed), so the misconfiguration is refused at boot instead of
     * silently emptying every group (issue #27). A member model that is not
     * an Eloquent model gets no group roles either and has no connection to
     * compare, and a product that binds its own GroupRoleSourceContract keeps its
     * own membership store, so neither is checked.
     *
     * It builds the member model, whose boot hooks may need services the
     * product sets up in its own providers, so the package provider runs it
     * once the application has booted, not from assert().
     *
     * @throws RuntimeException naming the key, the model and its connection
     */
    public function assertGroupMemberModelOnTheGroupConnection(ConfigRepository $config): void
    {
        $key = $config->get('access.group_member_model') !== null ? 'access.group_member_model' : 'auth.providers.users.model';
        $memberModel = $config->get($key);

        if (! is_string($memberModel) || ! is_subclass_of($memberModel, Model::class)) {
            return;
        }

        // The alias stays only while nothing rebinds GroupRoleSourceContract; a
        // product factory is never built here (it may need a request).
        if (! $this->app->isAlias(GroupRoleSourceContract::class) || $this->app->getAlias(GroupRoleSourceContract::class) !== EloquentGroupRoleSource::class) {
            return;
        }

        $groupConnectionName = $config->get('database.default');
        $memberConnectionName = (new $memberModel)->getConnectionName() ?? $groupConnectionName;

        if ($memberConnectionName !== $groupConnectionName) {
            $shownConnectionName = is_string($memberConnectionName) ? $memberConnectionName : get_debug_type($memberConnectionName);

            throw new RuntimeException(
                "{$key} [{$memberModel}] uses the connection [{$shownConnectionName}], but the group tables are read from the default connection; group members must use the default connection (see docs/adoption.md).",
            );
        }

        // Same connection, other table: a member id would name another account.
        $memberTable = (new $memberModel)->getTable();

        if ($memberTable !== MigrationSettings::usersTable()) {
            throw new RuntimeException(
                "{$key} [{$memberModel}] uses the table [{$memberTable}], but user_group_user.user_id points at [".MigrationSettings::usersTable().']; set access.users_table or the member model to the same table (see docs/adoption.md).',
            );
        }
    }

    /**
     * With Spatie teams on, the default NoTeamContext never knows the current
     * organisation: its switchTo() changes nothing, so an owner ceiling or a
     * queued job would read whichever team Spatie last had. The package
     * provider runs it once the application has booted, when every product
     * provider has set its bindings and config; access:check repeats it.
     *
     * @throws RuntimeException when the teams switch is invalid or teams lack a bound context
     */
    public function assertTeamContextTracksSpatieTeams(ConfigRepository $config): void
    {
        $hasTeams = $config->get('permission.teams');

        if (! is_bool($hasTeams)) {
            throw new RuntimeException('permission.teams must be a boolean.');
        }

        // The alias stays only while nothing rebinds the contract.
        if ($hasTeams && $this->app->isAlias(TeamContextContract::class)) {
            throw new RuntimeException(
                'permission.teams is on, but TeamContextContract is still the default NoTeamContext, which cannot keep organisations apart; bind it to SpatieTeamContext (see docs/adoption.md).',
            );
        }
    }

    /**
     * A present but invalid access.* value stops the boot with its full key
     * (F1): a typo such as "1" for a migration switch or a string for a guard
     * list would otherwise read as a different setting than the product meant.
     * Missing keys never reach here; the provider fills them with the shipped
     * defaults. The gate switches are checked by assertGateSelection().
     *
     * @throws RuntimeException naming the first invalid key
     * @throws InvalidArgumentException from the instance type and permission enum rules the migration and the vocabulary apply
     */
    public function assertConfigValues(ConfigRepository $config): void
    {
        $this->assertStringListSettings($config);
        $this->assertBooleanSettings($config);
        $this->assertOptionalStringSettings($config);
        $this->assertClassSettings($config);
        $this->assertPasswordPolicy($config);
        $this->assertStepUpIssuerAssurance($config);
    }

    private function assertStepUpIssuerAssurance(ConfigRepository $config): void
    {
        $issuers = $config->get('access.step_up.oidc_mfa_acr');
        $message = 'access.step_up.oidc_mfa_acr must map issuer URLs to non-empty lists of non-empty strings.';

        if (! is_array($issuers)) {
            throw new RuntimeException($message);
        }

        foreach ($issuers as $issuer => $levels) {
            if (! is_string($issuer) || filter_var($issuer, FILTER_VALIDATE_URL) === false
                || ! in_array(parse_url($issuer, PHP_URL_SCHEME), ['http', 'https'], true)
                || ! is_array($levels) || $levels === [] || ! array_is_list($levels)
                || array_filter($levels, static fn (mixed $level): bool => is_string($level) && trim($level) !== '') !== $levels) {
                throw new RuntimeException($message);
            }
        }
    }

    /**
     * An unknown policy would otherwise reach the first password form as a
     * ValueError, and a short one without MFA breaks NIST SP 800-63B-4.
     *
     * @throws RuntimeException when the policy is unknown, or below strong without access.passwords.mfa_required
     */
    private function assertPasswordPolicy(ConfigRepository $config): void
    {
        $policy = $config->get('access.passwords.policy');
        $policy = PasswordPolicyEnum::tryFrom(is_string($policy) ? $policy : get_debug_type($policy))
            ?? throw new RuntimeException('access.passwords.policy must be strong, medium or weak.');

        if ($policy !== PasswordPolicyEnum::Strong && $config->get('access.passwords.mfa_required') !== true) {
            throw new RuntimeException("access.passwords.policy {$policy->value} needs access.passwords.mfa_required true: below 15 characters a password must never be the only factor.");
        }
    }

    /**
     * @throws RuntimeException when a guard, route or type list is not a list of strings, or an exemption covers every route
     */
    private function assertStringListSettings(ConfigRepository $config): void
    {
        foreach (['api_guards', 'web_guards', 'two_factor.exempt_route_names', 'principals.types', 'passwords.context_words'] as $key) {
            $value = $config->get("access.{$key}");
            $isListOfStrings = is_array($value) && array_is_list($value)
                && array_filter($value, is_string(...)) === $value;

            if ($key === 'principals.types' && ($value === [] || ! $isListOfStrings)) {
                throw new RuntimeException("access.{$key} must be a non-empty list of strings.");
            }

            if (! $isListOfStrings) {
                throw new RuntimeException("access.{$key} must be a list of strings.");
            }
        }

        if (preg_grep('/^\*+$/', $config->array('access.two_factor.exempt_route_names')) !== []) {
            throw new RuntimeException('access.two_factor.exempt_route_names must not contain a bare *: it exempts every named route from two-factor authentication.');
        }
    }

    /**
     * A string such as "1" would read as true and switch a feature without a word.
     *
     * @throws RuntimeException when a switch is not a boolean
     */
    private function assertBooleanSettings(ConfigRepository $config): void
    {
        foreach (['trust_api_guard_in_console', 'migrations.groups', 'migrations.principals', 'migrations.locks', 'principals.organisation_required',
            'resource_grants.enabled', 'resource_grants.migrations', 'resource_grants.schedule', 'step_up.enabled', 'passwords.breach_check', 'passwords.mfa_required'] as $key) {
            if (! is_bool($config->get("access.{$key}"))) {
                throw new RuntimeException("access.{$key} must be a boolean.");
            }
        }

        $retention = $config->get('access.resource_grants.prune_days');

        if (! is_int($retention) || $retention < 365) {
            throw new RuntimeException('access.resource_grants.prune_days must be an integer of at least 365.');
        }
    }

    /**
     * @throws RuntimeException when a table, model or channel name is set but empty or not a string
     */
    private function assertOptionalStringSettings(ConfigRepository $config): void
    {
        // A non-Eloquent member class is allowed (it gets no group roles); a
        // name that is no class would silently empty every group.
        $memberModel = $config->get('access.group_member_model');

        if (is_string($memberModel) && $memberModel !== '' && ! class_exists($memberModel)) {
            throw new RuntimeException("access.group_member_model must be null or an existing class, got [{$memberModel}].");
        }

        foreach (['users_table', 'group_member_model'] as $key) {
            $value = $config->get("access.{$key}");

            if ($value !== null && (! is_string($value) || $value === '')) {
                throw new RuntimeException("access.{$key} must be null or a non-empty string.");
            }
        }
    }

    /**
     * The instance types, the permission enum and the principal model.
     *
     * @throws RuntimeException when one of them names no usable class
     * @throws InvalidArgumentException from the instance type and permission enum rules the migration and the vocabulary apply
     */
    private function assertClassSettings(ConfigRepository $config): void
    {
        // The same rules the principals migration applies, before a migration needs them.
        MigrationSettings::instanceTypes();

        // An empty ACCESS_PERMISSION_ENUM reads as '': unset, like null.
        $permissionEnum = $config->get('access.permission_enum');

        if ($permissionEnum !== null && ! is_string($permissionEnum)) {
            throw new RuntimeException('access.permission_enum must be null or a backed enum class name.');
        }

        if (is_string($permissionEnum) && $permissionEnum !== '') {
            // The vocabulary's own check, so boot and the first request agree.
            new SpatiePermissionVocabulary($permissionEnum);
        }

        $principalModel = $config->get('access.principals.model');

        if (! is_string($principalModel) || ! is_a($principalModel, Principal::class, true)) {
            throw new RuntimeException('access.principals.model must be '.Principal::class.' or a subclass.');
        }
    }

    /**
     * access.migrations.load was replaced by access.migrations.groups and
     * access.migrations.principals. A published config that still sets it
     * would silently load the group migration next to the product's own
     * tables (mergeConfigFrom merges shallowly), so boot fails instead.
     *
     * @throws RuntimeException when access.migrations.load is still set
     */
    public function assertNoLegacyMigrationsSwitch(ConfigRepository $config): void
    {
        if ($config->has('access.migrations.load')) {
            throw new RuntimeException(
                'access.migrations.load was replaced by access.migrations.groups and access.migrations.principals; see UPGRADING.md.',
            );
        }
    }

    /**
     * The externa compatibility switches (access.use_package_gate,
     * access.gate_shadow) were removed in 1.0: GateBefore always decides. A
     * published config that still asks for the legacy gate would silently
     * get the package gate instead, so boot fails; one that keeps the old
     * defaults changes nothing and passes.
     *
     * @throws RuntimeException when a removed switch asks for the legacy gate
     */
    public function assertNoLegacyGateSwitches(ConfigRepository $config): void
    {
        foreach (['access.use_package_gate' => true, 'access.gate_shadow' => false] as $key => $default) {
            $value = $config->get($key);

            if ($value !== null && $value !== $default) {
                throw new RuntimeException("{$key} was removed in 1.0: GateBefore always decides. Delete it from config/access.php; see UPGRADING.md.");
            }
        }
    }

    /**
     * Eloquent stamps a connection's reported name on every model it loads,
     * and the group member check trusts that name. Laravel takes it from the
     * `name` option after merging a URL's query options and the selected
     * read, write or direct variant over the base config. It finds the config
     * with Arr::get(), so a dotted name reaches a literal dotted key or a
     * connection nested inside another. Boot fails on all of these, since
     * each could let another database's users pass for a declared connection:
     * a dotted key, a `name` other than the key at the top level or in a
     * variant, and a `name` anywhere else (a nested connection).
     *
     * @throws RuntimeException naming the first connection that can report another name
     */
    public function assertConnectionNamesMatchTheirKeys(ConfigRepository $config): void
    {
        $connections = $config->get('database.connections', []);

        foreach (is_array($connections) ? $connections : [] as $key => $connection) {
            $key = (string) $key;

            if (str_contains($key, '.')) {
                throw new RuntimeException(
                    "Database connection [{$key}] has a dot in its key; Laravel would also resolve that name inside another connection, so rename it.",
                );
            }

            foreach ($this->connectionConfigurations($connection) as $configuration) {
                $this->assertReportsItsKey($key, $configuration);
            }
        }
    }

    /**
     * The connection's own options and, when it has a URL, the options
     * Laravel parses from it (a Stringable URL included).
     *
     * @return list<array<array-key, mixed>>
     */
    private function connectionConfigurations(mixed $connection): array
    {
        if (is_string($connection) || $connection instanceof Stringable) {
            $connection = ['url' => $connection];
        }

        if (! is_array($connection)) {
            return [];
        }

        $url = $connection['url'] ?? null;

        if (! is_string($url) && ! $url instanceof Stringable) {
            return [$connection];
        }

        return [$connection, (new ConfigurationUrlParser)->parseConfiguration((string) $url)];
    }

    /**
     * @param  array<array-key, mixed>  $configuration
     *
     * @throws RuntimeException when a reported name differs from the key or a name sits outside the variants
     */
    private function assertReportsItsKey(string $key, array $configuration): void
    {
        $reportedNames = array_key_exists('name', $configuration) ? [$configuration['name']] : [];
        $nestedOptions = [];

        foreach ($configuration as $option => $value) {
            if (! is_array($value)) {
                continue;
            }

            if (! in_array($option, ['read', 'write', 'direct'], true)) {
                $nestedOptions[] = $value;

                continue;
            }

            foreach (array_is_list($value) ? $value : [$value] as $variant) {
                if (! is_array($variant)) {
                    continue;
                }

                foreach ($this->connectionConfigurations($variant) as $variantConfiguration) {
                    if (array_key_exists('name', $variantConfiguration)) {
                        $reportedNames[] = $variantConfiguration['name'];
                    }
                }

                $nestedOptions = [...$nestedOptions, ...array_filter($variant, is_array(...))];
            }
        }

        foreach ($reportedNames as $reportedName) {
            if ($reportedName !== $key) {
                $shownName = is_string($reportedName) ? $reportedName : get_debug_type($reportedName);

                throw new RuntimeException(
                    "Database connection [{$key}] reports the name [{$shownName}]; remove that name so the connection is known by its key (see docs/adoption.md).",
                );
            }
        }

        foreach ($nestedOptions as $nestedOption) {
            if ($this->containsName($nestedOption)) {
                throw new RuntimeException(
                    "Database connection [{$key}] nests a 'name' outside its read, write and direct variants; move that connection to its own key (see docs/adoption.md).",
                );
            }
        }
    }

    /**
     * A `name` at any depth, a URL's query options included: Laravel parses
     * the `url` of whichever nested array a dotted connection name reaches.
     *
     * @param  array<array-key, mixed>  $options
     */
    private function containsName(array $options): bool
    {
        if (array_key_exists('name', $options)) {
            return true;
        }

        $urlOptions = $this->connectionConfigurations($options)[1] ?? null;

        if ($urlOptions !== null && $this->containsName($urlOptions)) {
            return true;
        }

        foreach ($options as $value) {
            if (is_array($value) && $this->containsName($value)) {
                return true;
            }
        }

        return false;
    }

    public function assertRequiredBindings(): void
    {
        $required = [
            ActorResolverContract::class,
            RoleCatalogContract::class,
            TwoFactorPolicyContract::class,
            TwoFactorResponderContract::class,
            AuthorizationResponderContract::class,
        ];

        foreach ($required as $abstract) {
            if (! $this->app->bound($abstract)) {
                throw new RuntimeException(
                    "qiick/laravel-access requires [{$abstract}] to be bound before boot (AC12).",
                );
            }
        }
    }

    /**
     * Only boolean false is accepted: Spatie registers its own Gate::before for
     * any truthy value (1, "1", "false", "yes"), and an unset key falls back to
     * Spatie's default of true. Its callback would grant the Gate user's
     * permissions to API actors, the gap GateBefore closes (AC1, AC2).
     *
     * @throws RuntimeException when the value is not exactly false
     */
    public function assertSpatiePermissionCheckMethodDisabled(ConfigRepository $config): void
    {
        $configuredValue = $config->get('permission.register_permission_check_method');

        if ($configuredValue !== false) {
            // The type tells an env() "0" or "off" (strings) apart from a missing key (null).
            $configuredType = get_debug_type($configuredValue);

            throw new RuntimeException(
                "permission.register_permission_check_method must be boolean false, got {$configuredType}; GateBefore replaces Spatie's Gate::before.",
            );
        }
    }

    /**
     * Every auth guard is either a web guard or an API guard. An unclassified
     * token guard would make its users look like web sessions, so API rules
     * (no super-admin, scopes ∩ owner) would not apply to them.
     *
     * @throws RuntimeException naming the first unclassified guard
     */
    public function assertEveryGuardClassified(ConfigRepository $config): void
    {
        $guards = $config->get('auth.guards', []);
        $webGuards = $config->get('access.web_guards', []);
        $apiGuards = $config->get('access.api_guards', []);
        $classifiedGuards = [
            ...(is_array($webGuards) ? $webGuards : []),
            ...(is_array($apiGuards) ? $apiGuards : []),
        ];

        foreach (array_keys(is_array($guards) ? $guards : []) as $guard) {
            if (! in_array($guard, $classifiedGuards, true)) {
                throw new RuntimeException(
                    "Auth guard [{$guard}] is in neither access.web_guards nor access.api_guards; classify it so API actors cannot pass as web sessions.",
                );
            }
        }
    }

    public function assertSpatieEventsEnabled(ConfigRepository $config): void
    {
        if ($config->get('permission.events_enabled') !== true) {
            throw new RuntimeException(
                'permission.events_enabled must be true; Access clears the resolver on Spatie role/permission events (A1).',
            );
        }
    }
}
