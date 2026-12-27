<?php

declare(strict_types=1);

namespace Qiick\Access\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\DatabaseManager;
use Illuminate\Hashing\HashManager;
use Illuminate\Validation\Rules\Password;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\PasswordPolicyEnum;
use Qiick\Access\ExclusiveSuperAdmin;
use Qiick\Access\Laravel\AccessBootChecks;
use Qiick\Access\Laravel\AccessSchemaService;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
use Qiick\Access\Passwords\Argon2IdHasher;
use Qiick\Access\Resources\ResourceRegistryService;
use Qiick\Access\Rules\CommonPasswordRule;
use Qiick\Access\Rules\ContextSpecificPasswordRule;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Throwable;

/**
 * `access:check` (fleet convention F2): the deploy pipeline and the product's
 * `<app>:upgrade` run it before a request needs the package. It repeats the
 * boot checks and adds what boot must not do: reach the default database and
 * find the Spatie and package tables the resolver and the principals read.
 * One line per problem, exit 1 on any.
 *
 * @internal
 */
final class CheckAccessCommand extends Command
{
    protected $signature = 'access:check';

    protected $description = 'Check the qiick/laravel-access configuration, bindings and tables';

    private const string PROBE_PASSWORD = 'access-check-probe';

    /** Reads the live schema and checks role holders without writing to the database. */
    public function handle(AccessBootChecks $checks, ConfigRepository $config, DatabaseManager $database, AccessSchemaService $schemaChecks): int
    {
        $problems = [];

        try {
            $checks->assert();
            $checks->assertTeamContextTracksSpatieTeams($config);
            $this->getLaravel()->make(EffectivePermissionResolver::class);
        } catch (Throwable $exception) {
            $problems[] = $exception->getMessage();
        }

        $problems = [...$problems, ...$this->passwordProblems($config), ...$this->tableProblems($config, $database, $schemaChecks)];

        foreach ($this->getLaravel()->isProduction() ? $this->passwordRuleWarnings() : [] as $warning) {
            $this->warn(OutputFormatter::escape($warning));
        }

        // A warning, because the contract is optional: boot has never required it.
        if (! $this->getLaravel()->bound(ActiveUsersContract::class)) {
            $this->warn('ActiveUsersContract is not bound, so a deactivated account keeps its permissions until its session ends; bind the query of active users.');
        }

        // Only once the tables are there: the listing reads them.
        if ($problems === []) {
            $exclusive = $this->getLaravel()->make(ExclusiveSuperAdmin::class);

            if (! $exclusive->listsEveryHolder()) {
                $problems[] = 'Super-admins through the groups of the bound GroupRoleSourceContract cannot be listed, so a mixed holder may go unreported; check them in the product.';
            }

            foreach ($exclusive->listsEveryHolder() ? $exclusive->mixedHolderIds() : [] as $id) {
                $problems[] = "User [{$id}] holds super-admin together with other roles, so its super-admin bypass is withheld; remove the other roles or super-admin through ExclusiveSuperAdmin::write().";
            }
        }

        if ($problems === []) {
            $this->info('qiick/laravel-access configuration, bindings and tables are ready.');

            return self::SUCCESS;
        }

        foreach ($problems as $problem) {
            $this->error(OutputFormatter::escape($problem));
        }

        return self::FAILURE;
    }

    /**
     * Argon2id is the fleet's hashing decision, and legacy bcrypt hashes move
     * to it only through the rehash on sign-in.
     *
     * @return list<string>
     */
    private function passwordProblems(ConfigRepository $config): array
    {
        $problems = [];

        if ($config->get('hashing.driver') !== 'argon2id') {
            $problems[] = 'hashing.driver must be argon2id; the package sets it, so remove the product override.';
        }

        if ($config->get('hashing.rehash_on_login', true) !== true) {
            $problems[] = 'hashing.rehash_on_login must be true, or legacy bcrypt hashes are never replaced with Argon2id.';
        }

        return [...$problems, ...$this->hasherProblems()];
    }

    /**
     * What runs, not what the config says: another provider or binding can
     * replace the driver or the Hasher contract after the package set them.
     *
     * @return list<string>
     */
    private function hasherProblems(): array
    {
        try {
            // Both write hashes: Hash::make() goes through the manager, injected services through the binding.
            $manager = $this->getLaravel()->make(HashManager::class);
            $writers = [
                'The hash manager driver' => $manager->driver(),
                'The Hasher binding' => $this->getLaravel()->make(Hasher::class),
            ];
        } catch (Throwable $exception) {
            return ['The configured hashing driver cannot be built: '.$exception->getMessage()];
        }

        foreach ($writers as $writer => $hasher) {
            $problem = $hasher instanceof Argon2IdHasher
                ? $this->probe($hasher, $writer, $manager)
                : "{$writer} is not the package's Argon2id driver; remove the product binding or Hash::extend() that replaces it.";

            if ($problem !== null) {
                return [$problem];
            }
        }

        return [];
    }

    /**
     * A test hash must be made and verify, at OWASP's Argon2id baseline: 19 MiB
     * of memory and two passes, and the manager must accept it the way
     * Eloquent's `hashed` cast does, or saving a hash from this writer throws.
     */
    private function probe(Argon2IdHasher $hasher, string $writer, HashManager $manager): ?string
    {
        try {
            $hash = $hasher->make(self::PROBE_PASSWORD);
        } catch (Throwable $exception) {
            // PHP without PASSWORD_ARGON2ID lands here too: "Argon2 hashing not supported."
            return "{$writer} cannot hash with Argon2id (build PHP with libargon2 or libsodium, check hashing.argon): ".$exception->getMessage();
        }

        /** @var array{memory_cost: int, time_cost: int} $options password_get_info() of an Argon2id hash */
        $options = $hasher->info($hash)['options'];

        if (! $hasher->check(self::PROBE_PASSWORD, $hash) || $options['memory_cost'] < 19456 || $options['time_cost'] < 2) {
            return "{$writer} hashes with memory {$options['memory_cost']} KiB and time {$options['time_cost']}; it must verify a test hash and meet the OWASP baseline of 19456 KiB and 2.";
        }

        // @phpstan-ignore argument.type (Laravel documents an array; the cast passes the hash string, as here)
        return $manager->isHashed($hash) && $manager->verifyConfiguration($hash) ? null
            : "{$writer} makes hashes the `hashed` cast refuses (memory {$options['memory_cost']} KiB, time {$options['time_cost']}, above hashing.argon); bind the Hasher contract to the manager's driver.";
    }

    /**
     * Warnings, not failures: a product may let its administrators choose a
     * shorter policy. Only a rule that breaks NIST SP 800-63B-4 is named.
     *
     * @return list<string>
     */
    private function passwordRuleWarnings(): array
    {
        try {
            $rule = Password::default();
        } catch (Throwable) {
            return ['Password::defaults() cannot be built; see access.passwords.policy above.'];
        }

        if (! $rule instanceof Password) {
            return ['Password::defaults() is not a Password rule, so the NIST SP 800-63B-4 policy cannot be checked.'];
        }

        /** @var array{min: int, max: int|null, mixedCase: bool, letters: bool, numbers: bool, symbols: bool, customRules: array<mixed>} $applied */
        $applied = $rule->appliedRules();
        $warnings = [];

        if ($applied['min'] < PasswordPolicyEnum::Strong->minLength()) {
            $warnings[] = "Password::defaults() accepts {$applied['min']} characters; NIST SP 800-63B-4 asks for ".PasswordPolicyEnum::Strong->minLength().' when the password is the only factor.';
        }

        // NIST SP 800-63B-4: verifiers SHOULD permit at least 64 characters.
        if ($applied['max'] !== null && $applied['max'] < 64) {
            $warnings[] = "Password::defaults() refuses passwords over {$applied['max']} characters; NIST SP 800-63B-4 asks to allow at least 64.";
        }

        if ($applied['mixedCase'] || $applied['letters'] || $applied['numbers'] || $applied['symbols']) {
            $warnings[] = 'Password::defaults() has composition rules, which NIST SP 800-63B-4 forbids; use PasswordPolicyService::rule().';
        }

        if (array_filter($applied['customRules'], static fn (mixed $custom): bool => $custom instanceof CommonPasswordRule) === []) {
            $warnings[] = 'Password::defaults() skips the common-password blocklist; use PasswordPolicyService::rule().';
        }

        if (array_filter($applied['customRules'], static fn (mixed $custom): bool => $custom instanceof ContextSpecificPasswordRule) === []) {
            $warnings[] = 'Password::defaults() skips the context-specific words; use PasswordPolicyService::rule().';
        }

        return $warnings;
    }

    /**
     * Spatie passes its configured table names straight to its relations, so
     * a missing or empty name is a problem of its own, not a default.
     *
     * @return list<string>
     */
    private function tableProblems(ConfigRepository $config, DatabaseManager $database, AccessSchemaService $schemaChecks): array
    {
        $problems = [];
        $tables = [];

        foreach (['roles', 'permissions', 'model_has_roles', 'model_has_permissions', 'role_has_permissions'] as $spatieTable) {
            $tableName = $config->get("permission.table_names.{$spatieTable}");

            if (is_string($tableName) && $tableName !== '') {
                $tables[] = $tableName;
            } else {
                $problems[] = "permission.table_names.{$spatieTable} must be a non-empty table name.";
            }
        }

        try {
            $schema = $database->connection()->getSchemaBuilder();

            foreach ($tables as $table) {
                if ($schema->getColumns($table) === []) {
                    $problems[] = "Table [{$table}] is missing on the default connection; run the migrations.";
                }
            }

            $schemaProblems = $schemaChecks->problems($schema, $this->readsPackageGroupTables());

            if ($schemaProblems !== []) {
                $problems = [...$problems, ...$schemaProblems,
                    'For a disposable beta database, run php artisan migrate:fresh --seed. See UPGRADING.md#upgrading-from-a-beta.'];
            }

            $problems = [...$problems, ...$schemaChecks->teamKeyProblems($schema)];
            $hasResourceGrants = $config->get('access.resource_grants.enabled') === true;

            if ($hasResourceGrants && $schemaProblems === []) {
                $invalidEffectCount = $schema->getConnection()->table('resource_grants')->useWritePdo()
                    ->whereNotIn('effect', GrantEffectEnum::cases())->count();

                if ($invalidEffectCount > 0) {
                    $problems[] = "Unrecognised values in [resource_grants.effect]. Affected row count is {$invalidEffectCount}. Review and correct the affected grants before serving traffic.";
                }
            }

            if ($hasResourceGrants && $this->getLaravel()->bound(ResourceRegistryService::class)) {
                $problems = [...$problems, ...$schemaChecks->candidateProblems(
                    $schema, $this->getLaravel()->make(ResourceRegistryService::class),
                )];
            }
        } catch (Throwable) {
            $problems[] = 'The default database connection ['.$database->getDefaultConnection().'] is unreachable or its schema could not be inspected.';
        }

        return $problems;
    }

    /**
     * A product source that cannot be built here is reported by the resolver
     * check above; its tables are its own.
     */
    private function readsPackageGroupTables(): bool
    {
        try {
            return $this->getLaravel()->make(GroupRoleSourceContract::class) instanceof EloquentGroupRoleSource;
        } catch (Throwable) {
            return false;
        }
    }
}
