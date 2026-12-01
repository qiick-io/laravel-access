<?php

declare(strict_types=1);

use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\Query\Builder;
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
    $connection->shouldReceive('table')->with('access_locks')->andReturn($row);

    return $connection;
}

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
