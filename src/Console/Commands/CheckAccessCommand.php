<?php

declare(strict_types=1);

namespace Qiick\Access\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\DatabaseManager;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\ExclusiveSuperAdmin;
use Qiick\Access\Laravel\AccessBootChecks;
use Qiick\Access\Laravel\AccessSchemaService;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
use Qiick\Access\Resources\ResourceRegistryService;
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

    /** Reads the live schema and checks role holders without writing to the database. */
    public function handle(AccessBootChecks $checks, ConfigRepository $config, DatabaseManager $database, AccessSchemaService $schemaChecks): int
    {
        $problems = [];

        try {
            $checks->assert();
            $this->getLaravel()->make(EffectivePermissionResolver::class);
        } catch (Throwable $exception) {
            $problems[] = $exception->getMessage();
        }

        $problems = [...$problems, ...$this->tableProblems($config, $database, $schemaChecks)];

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
