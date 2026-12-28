<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Illuminate\Container\Container;
use Illuminate\Database\Connection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use RuntimeException;
use Spatie\Permission\PermissionRegistrar;

/**
 * The table rules the package migrations add beyond columns and indexes, as
 * a public, idempotent helper.
 *
 * SQLite has no ALTER TABLE ADD CONSTRAINT, so the rules are triggers there,
 * and SQLite drops every trigger of a table when Laravel rebuilds it (adding
 * a foreign key, changing a column). AccessServiceProvider therefore calls
 * ensureConstraints() after every migrate run (MigrationsEnded), and product
 * migrations may call it themselves; on the other engines the rules are
 * CHECK constraints that survive, and the call only confirms them.
 *
 * - user_groups: is_instance only with a NULL organisation (C75);
 * - principals, when access.principals.organisation_required is true: only
 *   the access.principals.instance_types may lack an organisation, and those
 *   must also lack a user (C2).
 *
 * Both rules read the config when they run, as the migrations do: on SQLite a
 * config changed after migrating gives recreated triggers the new rule, while
 * the CHECK on the other engines keeps the rule it was created with. Keep the
 * config unchanged after migrating.
 *
 * Each rule applies only to a table the package owns (access.migrations.groups
 * / access.migrations.principals true); a product's own user_groups is never
 * touched. Rules are ensured on the given (default: the default) connection.
 *
 * Connections with a table prefix are not supported: the rule SQL and the
 * catalogue lookups use the bare table names.
 *
 * @api
 */
final class AccessSchema
{
    /** Resolve the configured users table when declaring a foreign key in a product migration. */
    public static function usersTable(): string
    {
        return MigrationSettings::usersTable();
    }

    /**
     * @param  Connection|null  $connection  default: the default connection
     */
    public static function ensureConstraints(?Connection $connection = null): void
    {
        $connection ??= DB::connection();
        $schema = $connection->getSchemaBuilder();

        // Only tables the package owns: a product that keeps its own
        // user_groups (access.migrations.groups = false) never gets the
        // package rule added to it.
        if (config('access.migrations.groups', true) === true && $schema->hasTable('user_groups')) {
            $isNumericBoolean = $connection->getDriverName() !== 'pgsql';

            self::ensureRule(
                $connection,
                'user_groups',
                'user_groups_instance_org_xor',
                // PostgreSQL has a real boolean; the other engines store 0/1.
                static fn (string $row): string => "{$row}is_instance = ".($isNumericBoolean ? '0' : 'false')." OR {$row}organisation_id IS NULL",
                'is_instance requires null organisation_id',
            );
        }

        if (config('access.migrations.principals', true) === true && $schema->hasTable('principals') && MigrationSettings::isOrganisationRequired()) {
            $instanceTypes = MigrationSettings::instanceTypes();

            self::ensureRule(
                $connection,
                'principals',
                'principals_organisation_rule',
                static fn (string $row): string => self::principalRule($instanceTypes, $row),
                'principal organisation rule violated',
            );
        }
    }

    /**
     * Converts Spatie's integer team columns to the UUIDs of the organisations
     * they point at, in roles, model_has_roles and model_has_permissions.
     * Products call it once, from their own migration, with the application in
     * maintenance mode: Spatie's tables belong to the product.
     *
     * No row is dropped. Every team must have an organisation with its own
     * UUID, and that is checked before the first change, so a failure leaves
     * the tables as they were. MySQL commits each ALTER; an interrupted run can
     * be repeated, because rows that already hold a UUID are kept.
     *
     * @param  string  $organisationsTable  the table the integer team ids point at
     * @param  string  $uuidColumn  its UUID column, the value user_groups.organisation_id holds
     * @param  string  $idColumn  its integer key, the value the team columns hold today
     * @param  Connection|null  $connection  default: the default connection
     *
     * @throws RuntimeException when a team has no organisation, or no UUID of its own
     */
    public static function convertTeamKeysToUuid(string $organisationsTable, string $uuidColumn = 'public_id', string $idColumn = 'id', ?Connection $connection = null): void
    {
        $connection ??= DB::connection();
        $teamKey = config()->string('permission.column_names.team_foreign_key', 'team_id');
        $uuids = $connection->table($organisationsTable)->useWritePdo()->pluck($uuidColumn, $idColumn)->all();
        $teamsByTable = [];

        foreach (self::teamTables() as $table) {
            $teamsByTable[$table] = [];

            foreach ($connection->table($table)->useWritePdo()->whereNotNull($teamKey)->distinct()->pluck($teamKey)->all() as $team) {
                if (Str::isUuid($team)) {
                    continue;
                }

                $uuid = is_int($team) || is_string($team) ? ($uuids[$team] ?? null) : null;

                if (! is_string($uuid) || ! Str::isUuid($uuid) || count(array_keys($uuids, $uuid)) !== 1) {
                    $shownTeam = json_encode($team);

                    throw new RuntimeException("Team [{$shownTeam}] in [{$table}.{$teamKey}] has no row with its own UUID in [{$organisationsTable}.{$uuidColumn}]; no team column was changed.");
                }

                $teamsByTable[$table][$team] = $uuid;
            }
        }

        foreach ($teamsByTable as $table => $teams) {
            self::convertTeamKey($connection, $table, $teamKey, $teams);
        }

        // Spatie caches the roles with their team ids.
        Container::getInstance()->make(PermissionRegistrar::class)->forgetCachedPermissions();
    }

    /** @param  array<array-key, string>  $uuidsByTeam */
    private static function convertTeamKey(Connection $connection, string $table, string $teamKey, array $uuidsByTeam): void
    {
        $schema = $connection->getSchemaBuilder();
        $driver = $connection->getDriverName();
        $isNullable = array_any($schema->getColumns($table), static fn (array $column): bool => $column['name'] === $teamKey && $column['nullable']);

        // SQLite stores text in an integer column as it is. Changing the column
        // would rebuild the table, and dropping the old one cascades to its pivots.
        if ($driver !== 'sqlite') {
            // Text first: it holds the old and the new ids while the rows change.
            $schema->table($table, static function (Blueprint $blueprint) use ($teamKey, $isNullable): void {
                $blueprint->string($teamKey, 36)->nullable($isNullable)->change();
            });
        }

        foreach ($uuidsByTeam as $team => $uuid) {
            $connection->table($table)->where($teamKey, (string) $team)->update([$teamKey => $uuid]);
        }

        if ($driver === 'pgsql') {
            // PostgreSQL converts text to uuid only when told how.
            $grammar = $connection->getQueryGrammar();
            $connection->statement("ALTER TABLE {$grammar->wrapTable($table)} ALTER COLUMN {$grammar->wrap($teamKey)} TYPE uuid USING {$grammar->wrap($teamKey)}::uuid");
        } elseif ($driver !== 'sqlite') {
            $schema->table($table, static function (Blueprint $blueprint) use ($teamKey, $isNullable): void {
                $blueprint->uuid($teamKey)->nullable($isNullable)->change();
            });
        }
    }

    /**
     * The Spatie tables that carry the team column.
     *
     * @internal
     *
     * @return list<string>
     */
    public static function teamTables(): array
    {
        return array_map(
            static fn (string $table): string => config()->string("permission.table_names.{$table}", $table),
            ['roles', 'model_has_roles', 'model_has_permissions'],
        );
    }

    /**
     * @param  \Closure(string): string  $rule  the rule, given the column prefix ('' in a CHECK, 'NEW.' in a trigger)
     */
    private static function ensureRule(Connection $connection, string $table, string $name, \Closure $rule, string $message): void
    {
        if ($connection->getDriverName() === 'sqlite') {
            foreach (['insert' => 'INSERT', 'update' => 'UPDATE'] as $suffix => $event) {
                $connection->statement(
                    "CREATE TRIGGER IF NOT EXISTS {$name}_{$suffix}"
                    ." BEFORE {$event} ON {$table} FOR EACH ROW WHEN NOT ({$rule('NEW.')})"
                    ." BEGIN SELECT RAISE(ABORT, '{$message}'); END",
                );
            }

            return;
        }

        if (! self::hasCheckConstraint($connection, $table, $name)) {
            $connection->statement("ALTER TABLE {$table} ADD CONSTRAINT {$name} CHECK ({$rule('')})");
        }
    }

    /** @internal Reads the current database constraint from the writer. */
    public static function hasCheckConstraint(Connection $connection, string $table, string $name): bool
    {
        if ($connection->getDriverName() === 'pgsql') {
            // By table too: another schema may hold a constraint of that name.
            return $connection->table('pg_constraint')->useWritePdo()->where('conname', $name)->where('contype', 'c')->whereRaw('conrelid = to_regclass(?)', [$table])->exists();
        }

        return $connection->table('information_schema.TABLE_CONSTRAINTS')->useWritePdo()
            ->where('CONSTRAINT_SCHEMA', $connection->getDatabaseName())
            ->where('TABLE_NAME', $table)
            ->where('CONSTRAINT_NAME', $name)
            ->where('CONSTRAINT_TYPE', 'CHECK')
            ->exists();
    }

    /**
     * @param  list<string>  $instanceTypes  validated plain type names
     */
    private static function principalRule(array $instanceTypes, string $row): string
    {
        if ($instanceTypes === []) {
            return "{$row}organisation_id IS NOT NULL";
        }

        $typeList = implode(', ', array_map(static fn (string $type): string => "'{$type}'", $instanceTypes));

        return "({$row}type IN ({$typeList}) AND {$row}organisation_id IS NULL AND {$row}user_id IS NULL)"
            ." OR ({$row}type NOT IN ({$typeList}) AND {$row}organisation_id IS NOT NULL)";
    }
}
