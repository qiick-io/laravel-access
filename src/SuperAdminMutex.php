<?php

declare(strict_types=1);

namespace Qiick\Access;

use Illuminate\Database\Connection;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\MySqlConnection;
use LogicException;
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
    public static function acquire(ConnectionInterface $connection, bool $shouldAdvance = true): void
    {
        $lockedVersion = self::version($connection->table(self::TABLE)->where('name', self::NAME)->lockForUpdate()->value('version'));

        if ($lockedVersion === null) {
            // A database that lost the seeded row (a truncate): the primary key keeps it single.
            $connection->table(self::TABLE)->insertOrIgnore(['name' => self::NAME]);
            $lockedVersion = self::version($connection->table(self::TABLE)->where('name', self::NAME)->lockForUpdate()->value('version'));
        }

        $snapshotVersion = self::version($connection->table(self::TABLE)->where('name', self::NAME)->value('version'));

        if ($lockedVersion === null || $snapshotVersion !== $lockedVersion) {
            // Retry loops match on the code or on the message's SQLSTATE, as for a driver's own error.
            throw new PDOException('SQLSTATE[40001]: Serialization failure: the transaction snapshot predates a concurrent super-admin change; retry the transaction.', 40001);
        }

        if ($shouldAdvance) {
            $connection->table(self::TABLE)->where('name', self::NAME)->update(['version' => $lockedVersion + 1]);
        }
    }

    /**
     * The mutex and the locking recount hold at every committed isolation
     * level, nested or not; READ UNCOMMITTED could read a writer's change it
     * later rolls back. Read on the primary; MySQL reports the session level,
     * so a one-shot SET TRANSACTION escapes this check, which the mutex does
     * not depend on. Call it before opening the transaction.
     *
     * @throws LogicException at READ UNCOMMITTED or on an unknown driver
     */
    public static function assertCommittedIsolation(ConnectionInterface $connection): void
    {
        // A connection that is not Laravel's names no driver, so it is refused.
        $driver = $connection instanceof Connection ? $connection->getDriverName() : '';
        $isolation = match ($driver) {
            // On the primary: the transaction runs there, and a replica's session can differ.
            'mysql', 'mariadb' => $connection->selectOne('select @@'.self::mysqlIsolationVariable($connection).' as isolation', [], false),
            'pgsql' => $connection->selectOne("select current_setting('transaction_isolation') as isolation", [], false),
            // Shared-cache SQLite reads another connection's uncommitted rows with this pragma on.
            'sqlite' => $connection->selectOne("select case when read_uncommitted = 1 then 'read uncommitted' else 'serializable' end as isolation from pragma_read_uncommitted"),
            default => null,
        };
        $level = is_object($isolation) && property_exists($isolation, 'isolation') && is_string($isolation->isolation)
            ? str_replace('-', ' ', strtolower($isolation->isolation))
            : '';

        if (! in_array($level, ['read committed', 'repeatable read', 'serializable'], true)) {
            throw new LogicException("Super-admin writes do not run on the [{$driver}] connection at isolation level [{$level}]: it could read uncommitted changes.");
        }
    }

    /**
     * MariaDB names the variable `tx_isolation` before 11.1 (10.11 is an LTS
     * until 2028) and adds `transaction_isolation` in 11.1; MySQL 8 has only
     * `transaction_isolation`.
     */
    private static function mysqlIsolationVariable(ConnectionInterface $connection): string
    {
        $isMariaDbBefore111 = $connection instanceof MySqlConnection
            && $connection->isMaria()
            && version_compare($connection->getServerVersion(), '11.1', '<');

        return $isMariaDbBefore111 ? 'tx_isolation' : 'transaction_isolation';
    }

    /** Drivers return the bigint as an int or a numeric string. */
    private static function version(mixed $value): ?int
    {
        return is_numeric($value) ? (int) $value : null;
    }
}
