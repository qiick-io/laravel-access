<?php

declare(strict_types=1);

namespace Qiick\Access;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Connection;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Support\Collection;
use LogicException;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\TwoFactorPolicyContract;
use RuntimeException;

/**
 * Who may manage super-admins, which targets are protected, and whether a change
 * would leave zero active super-admins.
 *
 * Counts through {@see EffectivePermissionResolver::isSuperAdmin()} (direct and
 * group), scoped to {@see ActiveUsersContract}. Break-glass local sign-in stays in
 * products / laravel-oidc; they combine {@see EffectivePermissionResolver::isDirectSuperAdmin()}
 * with {@see TwoFactorPolicyContract::hasUsableFactor()}.
 *
 * `wouldLeaveNoActiveSuperAdmin` first takes {@see SuperAdminMutex} (the one
 * mutex of every super-admin write, which also fails a stale snapshot as a
 * serialization failure), then `SELECT … FOR UPDATE` locks on the active-user
 * set and their role assignments, in a transaction on that set's
 * connection, so concurrent demotions cannot both commit to zero. The
 * recount uses locking (current) reads with resolver/relation caches
 * cleared. Every super-admin change goes through this guard or
 * ExclusiveSuperAdmin::write() on the active users' connection; a write
 * elsewhere takes no mutex and is not serialised.
 *
 * @api
 */
final class SuperAdminGuard
{
    public function __construct(
        private readonly EffectivePermissionResolver $resolver,
        private readonly ActiveUsersContract $activeUsers,
    ) {}

    public function canManageSuperAdmins(?Authenticatable $actor): bool
    {
        return $this->resolver->isActorSuperAdmin($actor);
    }

    public function isProtectedFrom(?Authenticatable $actor, Authenticatable $target): bool
    {
        // Protect the assignment as soon as it is scheduled, including when
        // an effective holder's bypass is withheld because of another role.
        return ! $this->canManageSuperAdmins($actor)
            && ($this->resolver->hasScheduledSuperAdminRole($target) || $this->resolver->holdsSuperAdminRole($target));
    }

    /**
     * Runs `$change` in one transaction the guard opens on the active users'
     * connection. When the instance had an active super-admin and would have
     * none afterwards, rolls back and returns true; otherwise commits and
     * returns false. Other failures roll back and are re-thrown; a deadlock
     * or serialization failure retries the whole transaction up to
     * `$attempts` times, so no callback may keep state across attempts.
     *
     * This is the one supported pattern for a guarded write, in this order:
     *
     * 1. the guard takes SuperAdminMutex;
     * 2. `$lock` takes the caller's own locks (the rows the write hangs on,
     *    the users it touches) with locking reads;
     * 3. the guard locks every active user and their role assignments;
     * 4. `$authorize` re-checks the actor against the locked state; throwing
     *    refuses the write;
     * 5. the guard counts with locking reads, runs `$change`, counts again.
     *
     * Inside another transaction on that connection it runs in a savepoint,
     * which it rolls back alone when the change would leave no super-admin,
     * at READ COMMITTED, REPEATABLE READ or SERIALIZABLE. When the outer
     * snapshot predates another super-admin write, the mutex throws a
     * serialization failure (SQLSTATE 40001) before any callback runs. Nested,
     * `$attempts` does not retry: the outer transaction's owner retries it.
     * The resolver's cache is flushed afterwards, so no verdict read inside a
     * rolled-back transaction survives.
     *
     * @param  callable(): mixed  $change
     * @param  (callable(): mixed)|null  $lock  the caller's locks, locking reads only
     * @param  (callable(): mixed)|null  $authorize  re-authorisation against the locked state
     * @param  positive-int  $attempts
     *
     * @throws LogicException before any callback runs, at READ UNCOMMITTED or on an unknown driver
     * @throws \PDOException SQLSTATE 40001 when the transaction's snapshot predates another super-admin write
     */
    public function wouldLeaveNoActiveSuperAdmin(callable $change, ?callable $lock = null, ?callable $authorize = null, int $attempts = 1): bool
    {
        // The connection the active users are locked and recounted on, so the
        // rollback undoes the change where those rows live.
        $connection = $this->activeUsers->query()->getConnection();
        $this->assertFreshSnapshot($connection);
        // Thrown inside the transaction to roll it back, caught below: not a concurrency error, so never retried.
        $wouldLeaveNoSuperAdmin = new RuntimeException('The change would leave no active super-admin.');

        try {
            $connection->transaction(function () use ($connection, $change, $lock, $authorize, $wouldLeaveNoSuperAdmin): void {
                SuperAdminMutex::acquire($connection);

                if ($lock !== null) {
                    $lock();
                }

                $activeUsers = $this->lockActiveUsersAndRoles();

                if ($authorize !== null) {
                    $authorize();
                }

                $hadActiveSuperAdmin = $this->hasActiveSuperAdmin($activeUsers);
                $change();

                if ($hadActiveSuperAdmin && ! $this->hasActiveSuperAdmin($this->lockActiveUsersAndRoles())) {
                    throw $wouldLeaveNoSuperAdmin;
                }
            }, $attempts);
        } catch (RuntimeException $exception) {
            if ($exception !== $wouldLeaveNoSuperAdmin) {
                throw $exception;
            }

            return true;
        } finally {
            // Verdicts read inside a rolled-back transaction (or savepoint) are void.
            $this->resolver->flush();
        }

        return false;
    }

    /**
     * SuperAdminMutex and the locking recount make every committed level
     * safe, nested or not: a stale snapshot fails as a serialization failure.
     * READ UNCOMMITTED is refused, read on the primary; MySQL reports the
     * session level, so a one-shot SET TRANSACTION escapes the check, which
     * the mutex does not depend on.
     *
     * @throws LogicException at READ UNCOMMITTED or on an unknown driver
     */
    private function assertFreshSnapshot(ConnectionInterface $connection): void
    {
        // A connection that is not Laravel's names no driver, so it is refused.
        $driver = $connection instanceof Connection ? $connection->getDriverName() : '';
        $isolation = match ($driver) {
            // On the primary: the transaction runs there, and a replica's session can differ.
            'mysql', 'mariadb' => $connection->selectOne('select @@transaction_isolation as isolation', [], false),
            'pgsql' => $connection->selectOne("select current_setting('transaction_isolation') as isolation", [], false),
            // Shared-cache SQLite reads another connection's uncommitted rows with this pragma on.
            'sqlite' => $connection->selectOne("select case when read_uncommitted = 1 then 'read uncommitted' else 'serializable' end as isolation from pragma_read_uncommitted"),
            default => null,
        };
        $level = is_object($isolation) && property_exists($isolation, 'isolation') && is_string($isolation->isolation)
            ? str_replace('-', ' ', strtolower($isolation->isolation))
            : '';

        if (! in_array($level, ['read committed', 'repeatable read', 'serializable'], true)) {
            throw new LogicException("SuperAdminGuard does not run on the [{$driver}] connection at isolation level [{$level}]: it could read uncommitted changes.");
        }
    }

    /**
     * Locks every active user, then their role assignments, with locking reads
     * only, so the first plain read (and the InnoDB snapshot) comes after.
     *
     * @return Collection<int, Authenticatable>
     */
    private function lockActiveUsersAndRoles(): Collection
    {
        /** @var Collection<int, mixed> $activeUsers */
        $activeUsers = $this->activeUsers->query()->lockForUpdate()->get();
        $activeUsers = $activeUsers->filter(static fn (mixed $user): bool => $user instanceof Authenticatable);

        foreach ($activeUsers as $user) {
            $this->resolver->lockRoleAssignments($user);
        }

        return $activeUsers;
    }

    /**
     * Decides super-admin from a fresh DB read: no warm resolver cache, no
     * stale Eloquent role relations.
     *
     * @param  Collection<int, Authenticatable>  $activeUsers
     */
    private function hasActiveSuperAdmin(Collection $activeUsers): bool
    {
        // Locking reads return the latest committed rows even where the
        // transaction's snapshot is older (InnoDB REPEATABLE READ).
        return $this->resolver->withLockingReads(function () use ($activeUsers): bool {
            foreach ($activeUsers as $user) {
                // Drop process-local cache and loaded roles/permissions so the next
                // isSuperAdmin() hits the database as it stands in this transaction.
                $this->resolver->forget($user);

                if ($this->resolver->isSuperAdmin($user)) {
                    return true;
                }
            }

            return false;
        });
    }
}
