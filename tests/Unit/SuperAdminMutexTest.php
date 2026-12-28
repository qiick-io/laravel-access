<?php

declare(strict_types=1);

use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\MariaDbConnection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Query\Builder;
use Qiick\Access\AccessAuthorityLockService;
use Qiick\Access\SuperAdminMutex;

/**
 * A connection whose access_locks row reads `$lockedVersion` through the
 * locking read and `$snapshotVersion` through the plain one, as a transaction
 * whose snapshot predates the last bump does; updates are recorded.
 */
function mutexConnection(mixed $lockedVersion, mixed $snapshotVersion, ArrayObject $updates): ConnectionInterface
{
    $locked = Mockery::mock(Builder::class);
    $locked->shouldReceive('value')->with('version')->andReturn($lockedVersion);

    $row = Mockery::mock(Builder::class);
    $row->shouldReceive('where')->andReturnSelf();
    $row->shouldReceive('lockForUpdate')->andReturn($locked);
    $row->shouldReceive('value')->with('version')->andReturn($snapshotVersion);
    $row->shouldReceive('update')->andReturnUsing(static function (array $values) use ($updates): int {
        $updates[] = $values;

        return 1;
    });

    $connection = Mockery::mock(ConnectionInterface::class);
    $connection->shouldReceive('transactionLevel')->andReturn(1);
    $connection->shouldReceive('table')->with('access_locks')->andReturn($row);

    return $connection;
}

it('exposes the shared authority lock with separate isolation and optional advancement', function (): void {
    $connection = Mockery::mock(MySqlConnection::class);
    $connection->shouldReceive('getDriverName')->andReturn('mysql');
    $connection->shouldReceive('isMaria')->andReturnFalse();
    $connection->shouldReceive('selectOne')->once()->with('select @@transaction_isolation as isolation', [], false)
        ->andReturn((object) ['isolation' => 'READ-UNCOMMITTED']);
    expect(fn () => AccessAuthorityLockService::assertCommittedIsolation($connection))
        ->toThrow(LogicException::class, 'could read uncommitted changes');

    $updates = new ArrayObject;
    $connection = mutexConnection(5, 5, $updates);
    AccessAuthorityLockService::acquire($connection, shouldAdvance: false);
    expect($updates->getArrayCopy())->toBe([]);
    AccessAuthorityLockService::acquire($connection);
    expect($updates->getArrayCopy())->toBe([['version' => 6]]);
});

it('cannot take the public authority lock outside a transaction', function (): void {
    $connection = Mockery::mock(ConnectionInterface::class);
    $connection->shouldReceive('transactionLevel')->once()->andReturn(0);
    $connection->shouldNotReceive('table');

    expect(fn () => AccessAuthorityLockService::acquire($connection, shouldAdvance: false))
        ->toThrow(LogicException::class, 'requires an open transaction');
});

it('fails as a retryable serialization failure when the snapshot predates the last bump', function (): void {
    $updates = new ArrayObject;

    expect(fn () => SuperAdminMutex::acquire(mutexConnection(5, 4, $updates)))
        ->toThrow(function (PDOException $exception): void {
            // Retry loops match the code or the driver-style message.
            expect($exception->getCode())->toBe(40001)
                ->and($exception->getMessage())->toStartWith('SQLSTATE[40001]')
                ->and($exception->getMessage())->toContain('retry the transaction');
        });

    expect($updates->getArrayCopy())->toBe([]);
});

it('bumps the version a driver returns as a numeric string', function (): void {
    $updates = new ArrayObject;

    SuperAdminMutex::acquire(mutexConnection('5', '5', $updates));

    expect($updates->getArrayCopy())->toBe([['version' => 6]]);
});

/*
 * MariaDB before 11.1 (10.11 LTS) knows only `tx_isolation`; reading
 * `transaction_isolation` there fails with error 1193 on every super-admin
 * write. MySQL 8 knows only `transaction_isolation`.
 */
it('reads the isolation variable the server knows', function (string $connectionClass, string $driver, bool $isMaria, string $serverVersion, string $variable): void {
    $connection = Mockery::mock($connectionClass);
    $connection->shouldReceive('getDriverName')->andReturn($driver);
    $connection->shouldReceive('isMaria')->andReturn($isMaria);
    $connection->shouldReceive('getServerVersion')->andReturn($serverVersion);
    $connection->shouldReceive('selectOne')
        ->once()
        ->with("select @@{$variable} as isolation", [], false)
        ->andReturn((object) ['isolation' => 'REPEATABLE-READ']);

    SuperAdminMutex::assertCommittedIsolation($connection);
})->with([
    'MariaDB 10.11' => [MariaDbConnection::class, 'mariadb', true, '10.11.6', 'tx_isolation'],
    'MariaDB 11.0' => [MariaDbConnection::class, 'mariadb', true, '11.0.6', 'tx_isolation'],
    'MariaDB 11.1' => [MariaDbConnection::class, 'mariadb', true, '11.1.2', 'transaction_isolation'],
    'MariaDB 11.4' => [MariaDbConnection::class, 'mariadb', true, '11.4.4', 'transaction_isolation'],
    'MariaDB 10.11 on the mysql driver' => [MySqlConnection::class, 'mysql', true, '10.11.6', 'tx_isolation'],
    'MySQL 8.4' => [MySqlConnection::class, 'mysql', false, '8.4.3', 'transaction_isolation'],
]);
