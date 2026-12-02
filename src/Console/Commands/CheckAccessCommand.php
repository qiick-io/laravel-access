<?php

declare(strict_types=1);

namespace Qiick\Access\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\DatabaseManager;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\ExclusiveSuperAdmin;
use Qiick\Access\Laravel\AccessBootChecks;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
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

    /** Reads table metadata only; writes nothing. */
    public function handle(AccessBootChecks $checks, ConfigRepository $config, DatabaseManager $database): int
    {
        $problems = [];

        try {
            $checks->assert();
            $this->getLaravel()->make(EffectivePermissionResolver::class);
        } catch (Throwable $exception) {
            $problems[] = $exception->getMessage();
        }

        $problems = [...$problems, ...$this->tableProblems($config, $database)];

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
    private function tableProblems(ConfigRepository $config, DatabaseManager $database): array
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

        $hasPackageGroupSource = $this->readsPackageGroupTables();
        $tables = [...$tables, ...$this->packageTables($config, $hasPackageGroupSource)];

        return [...$problems, ...$this->schemaProblems($config, $database, $tables, $hasPackageGroupSource)];
    }

    /**
     * Group tables are required when the package migrates them or its own
     * source reads them (Externa 1.x owns the same tables with the migrations
     * off); a product GroupRoleSourceContract keeps its own store.
     *
     * @return list<string>
     */
    private function packageTables(ConfigRepository $config, bool $hasPackageGroupSource): array
    {
        $tables = [];

        if ($config->get('access.migrations.groups') === true || $hasPackageGroupSource) {
            $tables = ['user_groups', 'user_group_user', 'user_group_role'];
        }

        // The provider's default: the principals migration loads unless switched off.
        if ($config->get('access.migrations.principals', true) === true) {
            $tables[] = 'principals';
        }

        if ($config->get('access.resource_grants.enabled') === true) {
            $tables = array_values(array_unique([...$tables, 'principals', 'user_groups', 'user_group_user',
                'user_group_role', 'resource_grants', 'resource_grant_terms', 'resource_grant_source_slots', 'resource_grant_registry', 'resource_grant_epochs']));
        }

        // Every super-admin write takes its mutex, whoever migrates the table.
        $tables[] = 'access_locks';

        return $tables;
    }

    /**
     * Missing tables and columns on the default connection, or one problem
     * when that connection is unreachable.
     *
     * @param  list<string>  $tables
     * @return list<string>
     */
    private function schemaProblems(ConfigRepository $config, DatabaseManager $database, array $tables, bool $hasPackageGroupSource): array
    {
        $problems = [];

        try {
            $connection = $database->connection();
            // The package writes through the primary, and hasTable() selects
            // through the read PDO, so the metadata is read on the writer.
            $connection->useWriteConnectionWhenReading();

            try {
                $schema = $connection->getSchemaBuilder();

                foreach ($tables as $table) {
                    if (! $schema->hasTable($table)) {
                        $problems[] = "Table [{$table}] is missing on the default connection; run the migrations.";
                    } elseif ($hasPackageGroupSource && $table === 'user_group_user' && ! $schema->hasColumn($table, 'starts_at')) {
                        $problems[] = 'Column [user_group_user.starts_at] is missing on the default connection; see the package upgrade instructions.';
                    }
                }

                // Legacy product-owned groups can serve before resource grants are enabled.
                if (($config->get('access.migrations.groups') === true || $config->get('access.resource_grants.enabled') === true)
                    && $schema->hasTable('user_groups') && ! $schema->hasColumn('user_groups', 'source_connection_public_id')) {
                    $problems[] = 'Column [user_groups.source_connection_public_id] is missing on the default connection; see the package upgrade instructions.';
                }

                if ($schema->hasTable('principals') && ! $schema->hasColumns('principals', ['source', 'source_connection_public_id', 'external_id'])) {
                    $problems[] = 'Columns [principals.source, principals.source_connection_public_id, principals.external_id] are required on the default connection; erasure would fail. See the package upgrade instructions.';
                }

                // AccessEraser writes granted_by whenever the table exists, so
                // an earlier beta schema would roll back every erasure.
                if ($schema->hasTable('user_group_user') && ! $schema->hasColumn('user_group_user', 'granted_by')) {
                    $problems[] = 'Column [user_group_user.granted_by] is missing on the default connection; erasure would fail. See the package upgrade instructions.';
                }
            } finally {
                $connection->useWriteConnectionWhenReading(false);
            }
        } catch (Throwable) {
            return [...$problems, 'The default database connection ['.$database->getDefaultConnection().'] is unreachable.'];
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
