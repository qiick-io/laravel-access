<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\PostgresConnection;
use Qiick\Access\Laravel\AccessSchema;
use Qiick\Access\Laravel\AccessSchemaService;

/*
 * The MySQL and PostgreSQL paths of the team key check and conversion, with a
 * connection that records the compiled SQL, so they are pinned on every CI
 * cell. IntegerTeamColumnTest proves them against the real engines.
 */

/**
 * @param  class-string<Connection>  $connectionClass
 * @param  array<string, string>  $types  the organisation_id type of each table
 * @param  array<string, list<mixed>>  $teams  the distinct teams of each table
 * @return array{Connection, ArrayObject<int, array{string, array<mixed>}>}
 */
function teamKeyConnection(string $connectionClass, array $types, array $teams = []): array
{
    $statements = new ArrayObject;
    $connection = Mockery::mock("{$connectionClass}[getServerVersion,select,statement,update]", [
        static fn () => throw new LogicException('No server.'), 'product_db', '',
        ['driver' => $connectionClass === PostgresConnection::class ? 'pgsql' : 'mysql'],
    ]);
    $connection->shouldReceive('getServerVersion')->andReturn('8.4.0');
    $connection->shouldReceive('select')->andReturnUsing(static function (string $sql) use ($types, $teams): array {
        foreach ($types as $table => $type) {
            if (str_contains($sql, "'{$table}'")) {
                $isNullable = in_array($table, ['team_roles', 'user_groups'], true);
                $column = static fn (string $name, string $typeName, bool $canBeNull): stdClass => (object) [
                    'name' => $name, 'type_name' => $typeName, 'type' => $typeName, 'collation' => null, 'nullable' => $canBeNull ? 'YES' : 'NO',
                    'default' => null, 'comment' => null, 'expression' => null, 'extra' => '', 'generated' => null,
                ];

                return [$column('id', 'bigint', ! $isNullable), $column('organisation_id', $type, $isNullable)];
            }
        }

        if (str_contains($sql, 'organisations')) {
            return [(object) ['id' => 7, 'public_id' => '01998a45-0000-7000-8000-000000000007'], (object) ['id' => 195, 'public_id' => '195a4567-e89b-42d3-a456-426614174000']];
        }

        foreach ($teams as $table => $values) {
            if (str_contains($sql, $table)) {
                return array_map(static fn (mixed $value): stdClass => (object) ['organisation_id' => $value], $values);
            }
        }

        return [];
    });
    $record = static function (string $sql, array $bindings = []) use ($statements): int {
        $statements[] = [str_replace(['`', '"'], '', $sql), $bindings];

        return 1;
    };
    $connection->shouldReceive('statement')->andReturnUsing(static fn (string $sql, array $bindings = []): bool => $record($sql, $bindings) === 1);
    $connection->shouldReceive('update')->andReturnUsing($record);

    return [$connection, $statements];
}

beforeEach(function (): void {
    config()->set('permission.teams', true);
    config()->set('permission.column_names.team_foreign_key', 'organisation_id');
    // A renamed Spatie table.
    config()->set('permission.table_names.roles', 'team_roles');
});

it('converts through text and keeps nullability and rows that already hold a UUID', function (string $connectionClass, array $expected): void {
    [$connection, $statements] = teamKeyConnection($connectionClass,
        ['team_roles' => 'bigint', 'model_has_roles' => 'bigint', 'model_has_permissions' => 'bigint'],
        // An interrupted run left one converted row in front of the others.
        ['team_roles' => ['01998a45-0000-7000-8000-000000000007', 195], 'model_has_roles' => ['7']]);

    AccessSchema::convertTeamKeysToUuid('organisations', connection: $connection);

    expect($statements->getArrayCopy())->toBe($expected);
})->with([
    'mysql' => [MySqlConnection::class, [
        ['alter table team_roles modify organisation_id varchar(36) null', []],
        ['update team_roles set organisation_id = ? where organisation_id = ?', ['195a4567-e89b-42d3-a456-426614174000', '195']],
        ['alter table team_roles modify organisation_id char(36) null', []],
        ['alter table model_has_roles modify organisation_id varchar(36) not null', []],
        ['update model_has_roles set organisation_id = ? where organisation_id = ?', ['01998a45-0000-7000-8000-000000000007', '7']],
        ['alter table model_has_roles modify organisation_id char(36) not null', []],
        ['alter table model_has_permissions modify organisation_id varchar(36) not null', []],
        ['alter table model_has_permissions modify organisation_id char(36) not null', []],
    ]],
]);

it('casts the text column to uuid on PostgreSQL', function (): void {
    [$connection, $statements] = teamKeyConnection(PostgresConnection::class,
        ['team_roles' => 'int8', 'model_has_roles' => 'int8', 'model_has_permissions' => 'int8'], ['team_roles' => [195]]);

    AccessSchema::convertTeamKeysToUuid('organisations', connection: $connection);
    $sql = array_column($statements->getArrayCopy(), 0);

    expect($sql[0])->toStartWith('alter table team_roles alter column organisation_id type varchar(36)')
        ->and($sql)->toContain(
            'update team_roles set organisation_id = ? where organisation_id = ?',
            'ALTER TABLE team_roles ALTER COLUMN organisation_id TYPE uuid USING organisation_id::uuid',
            'ALTER TABLE model_has_roles ALTER COLUMN organisation_id TYPE uuid USING organisation_id::uuid',
            'ALTER TABLE model_has_permissions ALTER COLUMN organisation_id TYPE uuid USING organisation_id::uuid',
        )
        ->and(array_filter($sql, static fn (string $statement): bool => str_contains($statement, 'char(36)') && ! str_contains($statement, 'varchar')))->toBe([]);
});

it('names every integer team column next to UUID organisations', function (string $connectionClass, string $integer, string $uuid): void {
    $service = app(AccessSchemaService::class);
    $problems = static fn (array $types): array => $service->teamKeyProblems(teamKeyConnection($connectionClass, $types)[0]->getSchemaBuilder());
    $stock = ['team_roles' => $integer, 'model_has_roles' => $integer, 'model_has_permissions' => $integer];

    expect($problems([...$stock, 'user_groups' => $uuid]))->toBe(array_map(
        static fn (string $table): string => "Column [{$table}.organisation_id] is [{$integer}], but organisations are UUIDs; convert it with AccessSchema::convertTeamKeysToUuid() (see docs/adoption.md).",
        array_keys($stock),
    ))
        ->and($problems([...$stock, 'team_roles' => $uuid, 'user_groups' => $uuid]))->toHaveCount(2)
        // Integer organisations throughout, or no group tables.
        ->and($problems([...$stock, 'user_groups' => $integer]))->toBe([])
        ->and($problems($stock))->toBe([])
        // A Spatie table without the column is reported by its own check.
        ->and($problems(['user_groups' => $uuid]))->toBe([]);

    config()->set('permission.teams', false);
    expect($problems([...$stock, 'user_groups' => $uuid]))->toBe([]);
})->with([
    'mysql' => [MySqlConnection::class, 'bigint', 'char'],
    'pgsql' => [PostgresConnection::class, 'int8', 'uuid'],
]);
