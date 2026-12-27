<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\MariaDbConnection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\PostgresConnection;
use Illuminate\Database\SQLiteConnection;
use Qiick\Access\Groups\GroupRoleBoundaryService;

/*
 * Organisation ids compare as text on every engine, so a UUID never meets an
 * integer team column. The engines group runs the same boundary for real.
 */

/**
 * @param  class-string<Connection>  $connectionClass
 */
function boundaryConnection(string $connectionClass): Connection
{
    return new $connectionClass(static fn () => throw new LogicException('The query is only compiled.'));
}

it('compares the role and group organisations as text', function (string $connectionClass, string $expected): void {
    $query = boundaryConnection($connectionClass)->table('user_groups');
    GroupRoleBoundaryService::restrict($query, 'roles.organisation_id');

    expect(str_replace(['`', '"'], '', $query->toSql()))->toBe("select * from user_groups where (roles.organisation_id is null or {$expected})")
        ->and($query->getBindings())->toBe([]);
})->with([
    'mysql' => [MySqlConnection::class, 'CAST(roles.organisation_id AS CHAR(36)) = CAST(user_groups.organisation_id AS CHAR(36))'],
    'mariadb' => [MariaDbConnection::class, 'CAST(roles.organisation_id AS CHAR(36)) = CAST(user_groups.organisation_id AS CHAR(36))'],
    'pgsql' => [PostgresConnection::class, 'lower(CAST(roles.organisation_id AS text)) = lower(CAST(user_groups.organisation_id AS text))'],
    'sqlite' => [SQLiteConnection::class, 'CAST(roles.organisation_id AS text) = CAST(user_groups.organisation_id AS text)'],
]);

it('binds the current organisation as text', function (string $connectionClass, string|int $organisationId, string $expected, string $binding): void {
    $query = boundaryConnection($connectionClass)->table('user_groups')->whereNull('organisation_id');
    GroupRoleBoundaryService::orWhereOrganisation($query, 'user_groups.organisation_id', $organisationId);

    expect(str_replace(['`', '"'], '', $query->toSql()))->toBe("select * from user_groups where organisation_id is null or {$expected}")
        ->and($query->getBindings())->toBe([$binding]);
})->with([
    'mysql integer' => [MySqlConnection::class, 195, 'CAST(user_groups.organisation_id AS CHAR(36)) = ?', '195'],
    'mysql text' => [MySqlConnection::class, 'ORG-A', 'CAST(user_groups.organisation_id AS CHAR(36)) = ?', 'ORG-A'],
    'pgsql integer' => [PostgresConnection::class, 195, 'lower(CAST(user_groups.organisation_id AS text)) = ?', '195'],
    // PostgreSQL prints a uuid in lower case.
    'pgsql text' => [PostgresConnection::class, 'ORG-A', 'lower(CAST(user_groups.organisation_id AS text)) = ?', 'org-a'],
    'sqlite integer' => [SQLiteConnection::class, 195, 'CAST(user_groups.organisation_id AS text) = ?', '195'],
    'sqlite text' => [SQLiteConnection::class, 'ORG-A', 'CAST(user_groups.organisation_id AS text) = ?', 'ORG-A'],
]);
