<?php

declare(strict_types=1);

namespace Qiick\Access;

use Illuminate\Database\ConnectionInterface;
use PDOException;

/**
 * The one mutex of every super-admin write: the `super_admin` row of
 * access_locks. Taking it serialises SuperAdminGuard and
 * ExclusiveSuperAdmin::write(), and its version proves the caller's snapshot
 * is current, at any isolation level and inside another transaction:
 *
 * - the locking read waits for the previous writer and returns the latest
 *   committed version (PostgreSQL REPEATABLE READ / SERIALIZABLE raise a
 *   serialization failure instead when the row changed after the snapshot);
 * - the plain read returns the version the transaction's snapshot holds; on
 *   InnoDB REPEATABLE READ a snapshot fixed before the last write differs;
 * - the update bumps the version, so the next writer can tell, and on SQLite
 *   takes the write lock (a stale or dirty reader cannot get it).
 *
 * @internal
 */
final class SuperAdminMutex
{
    private const string TABLE = 'access_locks';

    private const string NAME = 'super_admin';

    /**
     * Call first in the transaction that may change who is super-admin.
     *
     * @throws PDOException SQLSTATE 40001 when the snapshot predates another super-admin write: retry the whole transaction
     */
    public static function acquire(ConnectionInterface $connection): void
    {
        $lockedVersion = self::version($connection->table(self::TABLE)->where('name', self::NAME)->lockForUpdate()->value('version'));

        if ($lockedVersion === null) {
            // A database that lost the seeded row (a truncate): the primary key keeps it single.
            $connection->table(self::TABLE)->insertOrIgnore(['name' => self::NAME]);
            $lockedVersion = self::version($connection->table(self::TABLE)->where('name', self::NAME)->lockForUpdate()->value('version'));
        }

        $snapshotVersion = self::version($connection->table(self::TABLE)->where('name', self::NAME)->value('version'));

        if ($lockedVersion === null || $snapshotVersion !== $lockedVersion) {
            throw new PDOException('The transaction snapshot predates a concurrent super-admin change; retry the transaction.', 40001);
        }

        $connection->table(self::TABLE)->where('name', self::NAME)->update(['version' => $lockedVersion + 1]);
    }

    /** Drivers return the bigint as an int or a numeric string. */
    private static function version(mixed $value): ?int
    {
        return is_numeric($value) ? (int) $value : null;
    }
}
