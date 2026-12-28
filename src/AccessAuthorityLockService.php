<?php

declare(strict_types=1);

namespace Qiick\Access;

use Illuminate\Database\ConnectionInterface;
use LogicException;

/**
 * Serializes product authority changes with package authorization writes.
 *
 * @api
 */
final class AccessAuthorityLockService
{
    /**
     * Verify the connection's committed isolation before opening the transaction.
     *
     * @throws LogicException on an unsupported driver or uncommitted isolation
     */
    public static function assertCommittedIsolation(ConnectionInterface $connection): void
    {
        SuperAdminMutex::assertCommittedIsolation($connection);
    }

    /**
     * Take the shared lock first in the transaction. Pass false for a read-only
     * authority check that must serialize with writes without advancing the version.
     *
     * @throws LogicException when the caller has no open transaction
     * @throws \PDOException SQLSTATE 40001 when the whole transaction must be retried
     */
    public static function acquire(ConnectionInterface $connection, bool $shouldAdvance = true): void
    {
        if ($connection->transactionLevel() === 0) {
            throw new LogicException('The Access authority lock requires an open transaction.');
        }

        SuperAdminMutex::acquire($connection, $shouldAdvance);
    }
}
