<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Illuminate\Database\Connection;
use Illuminate\Database\Schema\Builder;
use Qiick\Access\Resources\ResourceRegistryService;

/**
 * Checks the live package schema on the writer before deployments use it.
 *
 * @internal
 *
 * @phpstan-type TableContract array{nullability: array<string, bool>, attributes: array<string, array<'generation'|'type'|'type_name'|'collation', string>>, primary?: list<string>, unique?: list<list<string>>, indexes?: list<list<string>>, namedIndexes?: list<string>, foreignKeys?: array<string, array{string, string}>, constraint?: string}
 */
final class AccessSchemaService
{
    /** @return list<string> */
    public function problems(Builder $schema, bool $hasPackageGroupSource): array
    {
        $connection = $schema->getConnection();
        $hasGroupMigrations = config('access.migrations.groups', true) === true;
        $hasPrincipalMigration = config('access.migrations.principals', true) === true;
        $hasResourceGrants = config('access.resource_grants.enabled') === true;

        /** @var array<string, TableContract> $contracts */
        $contracts = require __DIR__.'/../../database/schema/access.php';
        $problems = [];

        foreach ($contracts as $table => $contract) {
            $problems = [...$problems, ...$this->tableProblems($schema, $table, $contract)];
        }

        // Maintain the smaller supported contract for existing product-owned
        // group and principal tables until they opt into resource grants.
        if (! $hasGroupMigrations && ! $hasResourceGrants) {
            $memberships = array_column($schema->getColumns('user_group_user'), 'name');

            if ($hasPackageGroupSource) {
                foreach (['user_groups', 'user_group_user', 'user_group_role'] as $table) {
                    if ($schema->getColumns($table) === []) {
                        $problems[] = $this->missingTable($table);
                    }
                }

                if ($memberships !== [] && ! in_array('starts_at', $memberships, true)) {
                    $problems[] = 'Column [user_group_user.starts_at] is missing on the default connection.';
                }
            }

            if ($memberships !== [] && ! in_array('granted_by', $memberships, true)) {
                $problems[] = 'Column [user_group_user.granted_by] is missing on the default connection; erasure would fail.';
            }
        }

        if (! $hasPrincipalMigration && ! $hasResourceGrants) {
            $principalColumns = array_column($schema->getColumns('principals'), 'name');

            if ($principalColumns !== [] && array_diff(['source', 'source_connection_public_id', 'external_id'], $principalColumns) !== []) {
                $problems[] = 'Columns [principals.source, principals.source_connection_public_id, principals.external_id] are required on the default connection; erasure would fail.';
            }
        }

        return $problems;
    }

    /**
     * Spatie's stock migration makes the team column a bigint, while
     * user_groups.organisation_id is a uuid. PostgreSQL refuses to compare
     * them, and MySQL reads the UUID as its leading digits, so it can match
     * another organisation. SQLite compares by value and is not checked.
     *
     * @return list<string>
     */
    public function teamKeyProblems(Builder $schema): array
    {
        // Spatie reads any truthy value as on.
        if (! config('permission.teams') || $schema->getConnection()->getDriverName() === 'sqlite') {
            return [];
        }

        $organisation = array_column($schema->getColumns('user_groups'), 'type_name', 'name')['organisation_id'] ?? null;

        // A product's own group tables may use integer organisations throughout.
        if ($organisation === null || self::isIntegerType($organisation)) {
            return [];
        }

        $teamKey = config()->string('permission.column_names.team_foreign_key', 'team_id');
        $problems = [];

        foreach (AccessSchema::teamTables() as $table) {
            $type = array_column($schema->getColumns($table), 'type_name', 'name')[$teamKey] ?? null;

            if ($type !== null && self::isIntegerType($type)) {
                $problems[] = "Column [{$table}.{$teamKey}] is [{$type}], but organisations are UUIDs; convert it with AccessSchema::convertTeamKeysToUuid() (see docs/adoption.md).";
            }
        }

        return $problems;
    }

    /** `bigint` on MySQL and MariaDB, `int8` on PostgreSQL. */
    private static function isIntegerType(string $type): bool
    {
        return str_contains($type, 'int');
    }

    /** @return list<string> */
    public function candidateProblems(Builder $schema, ResourceRegistryService $registry): array
    {
        $problems = [];

        foreach ($registry->types() as $resource) {
            $required = array_filter([$resource->recordColumn, $resource->organisationColumn, $resource->fieldColumn], 'is_string');

            foreach ($resource->scopes as $scope) {
                if (is_string($scope)) {
                    $required[] = $scope;
                }
            }

            foreach ($resource->attributes as $attribute) {
                if ($attribute->relation === null) {
                    $required[] = $attribute->column;
                }
            }

            foreach ($resource->candidateTables as $table) {
                $columns = array_column($schema->getColumns($table), 'name');

                if ($columns === []) {
                    $problems[] = $this->missingTable($table);
                } else {
                    foreach (array_diff(array_unique($required), $columns) as $column) {
                        $problems[] = "Column [{$table}.{$column}] is missing on a registered resource candidate.";
                    }
                }
            }
        }

        return $problems;
    }

    /**
     * @param  TableContract  $contract
     * @return list<string>
     */
    private function tableProblems(Builder $schema, string $table, array $contract): array
    {
        $columns = array_column($schema->getColumns($table), null, 'name');

        if ($columns === []) {
            return [$this->missingTable($table)];
        }

        $connection = $schema->getConnection();
        $problems = [];

        foreach ($contract['nullability'] as $name => $isNullable) {
            if (! isset($columns[$name])) {
                $problems[] = "Column [{$table}.{$name}] is missing.";
            } elseif ($columns[$name]['nullable'] !== $isNullable) {
                $nullability = $isNullable ? 'allow NULL' : 'be NOT NULL';
                $problems[] = "Column [{$table}.{$name}] must {$nullability}.";
            }
        }

        foreach (array_intersect_key($contract['attributes'], $columns) as $name => $attributes) {
            $column = $columns[$name];
            $column['generation'] = $column['generation']['type'] ?? null;

            foreach ($attributes as $attribute => $expected) {
                if ($column[$attribute] !== $expected) {
                    $problems[] = "Column [{$table}.{$name}] must have {$attribute} [{$expected}].";
                }
            }
        }

        $indexes = $schema->getIndexes($table);
        $expectedIndexes = [
            'primary' => isset($contract['primary']) ? [$contract['primary']] : [],
            'unique' => $contract['unique'] ?? [],
            'index' => $contract['indexes'] ?? [],
        ];

        foreach ($expectedIndexes as $kind => $columnSets) {
            foreach ($columnSets as $indexColumns) {
                // Lookup indexes can cover more columns. Constraints must enforce the exact key.
                $isPresent = array_any($indexes, static fn (array $index): bool => $kind === 'index'
                    ? array_slice($index['columns'], 0, count($indexColumns)) === $indexColumns
                    : $index[$kind] && $index['columns'] === $indexColumns);

                if (! $isPresent) {
                    $label = $kind === 'index' ? 'index' : "{$kind} index";
                    $problems[] = "Missing {$label} on [{$table}.".implode(', ', $indexColumns).'].';
                }
            }
        }

        if (isset($contract['foreignKeys'])) {
            $foreignKeys = $schema->getForeignKeys($table);

            foreach ($contract['foreignKeys'] as $name => [$target, $onDelete]) {
                $targetTable = $connection->getTablePrefix().$target;
                $isPresent = array_any($foreignKeys, static fn (array $key): bool => $key['columns'] === [$name]
                    && $key['foreign_table'] === $targetTable
                    && $key['foreign_columns'] === ['id']
                    && $key['on_delete'] === $onDelete);

                if (! $isPresent) {
                    $problems[] = "Missing foreign key on [{$table}.{$name}] to [{$target}.id] with ON DELETE ".strtoupper($onDelete).'.';
                }
            }
        }

        foreach (array_diff($contract['namedIndexes'] ?? [], array_column($indexes, 'name')) as $name) {
            $problems[] = "Missing index [{$name}] on [{$table}].";
        }

        if (isset($contract['constraint'])) {
            $problems = [...$problems, ...$this->constraintProblems($connection, $table, $contract['constraint'])];
        }

        return $problems;
    }

    /** @return list<string> */
    private function constraintProblems(Connection $connection, string $table, string $name): array
    {
        if ($connection->getDriverName() !== 'sqlite') {
            return AccessSchema::hasCheckConstraint($connection, $table, $name) ? [] : ["Missing check constraint [{$name}] on [{$table}]."];
        }

        $triggers = $connection->table('sqlite_master')->useWritePdo()
            ->where('type', 'trigger')->where('tbl_name', $table)->selectRaw('lower(name) as name')->pluck('name')->all();
        $problems = [];

        foreach (["{$name}_insert", "{$name}_update"] as $trigger) {
            // SQLite trigger names are case-insensitive.
            if (! in_array($trigger, $triggers, true)) {
                $problems[] = "Missing trigger [{$trigger}] on [{$table}].";
            }
        }

        return $problems;
    }

    private function missingTable(string $table): string
    {
        return "Table [{$table}] is missing on the default connection; run the migrations.";
    }
}
