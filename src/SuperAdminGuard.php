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
 * `wouldLeaveNoActiveSuperAdmin` takes `SELECT … FOR UPDATE` locks on the
 * active-user set, in a transaction on that set's connection, so concurrent
 * demotions cannot both commit to zero, then locks each user's role
 * assignments the same way and recounts from the database with
 * resolver/relation caches cleared.
 *
 * The recount's plain reads must see what the locks waited for, so the guard
 * opens the transaction itself (an outer one may already hold an older
 * InnoDB snapshot) and refuses an isolation level whose snapshot predates the
 * locks: PostgreSQL REPEATABLE READ, and READ UNCOMMITTED anywhere. Every
 * super-admin demotion writes on the active users' connection through this
 * guard; a write elsewhere is not serialised by its locks.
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
     * 1. `$lock` takes the caller's own locks (the rows the write hangs on,
     *    the users it touches) with locking reads only: a plain read here
     *    would fix the InnoDB snapshot before the guard's locks, and the
     *    recount could miss a demotion committed while it waited;
     * 2. the guard locks every active user and their role assignments;
     * 3. `$authorize` re-checks the actor against the locked state; plain
     *    reads are safe from here on, and throwing refuses the write;
     * 4. the guard counts, runs `$change`, and counts again.
     *
     * Never call it inside another transaction: it refuses.
     *
     * @param  callable(): mixed  $change
     * @param  (callable(): mixed)|null  $lock  the caller's locks, locking reads only
     * @param  (callable(): mixed)|null  $authorize  re-authorisation against the locked state
     * @param  positive-int  $attempts
     *
     * @throws LogicException before any callback runs, inside another transaction on that connection or under an unsupported isolation level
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
            $connection->transaction(function () use ($change, $lock, $authorize, $wouldLeaveNoSuperAdmin): void {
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
        }

        return false;
    }

    /**
     * The guard's snapshot must start after its locks: no transaction open
     * yet, and an isolation level whose plain reads see what a lock waited for.
     *
     * @throws LogicException when the recount could read an older snapshot
     */
    private function assertFreshSnapshot(ConnectionInterface $connection): void
    {
        if ($connection->transactionLevel() > 0) {
            throw new LogicException('SuperAdminGuard::wouldLeaveNoActiveSuperAdmin() must open the transaction itself: inside another one, the recount could read an older snapshot. Pass the caller\'s locks as $lock and its authorisation as $authorize instead.');
        }

        // A connection that is not Laravel's names no driver, so it is refused.
        $driver = $connection instanceof Connection ? $connection->getDriverName() : '';
        $isolation = match ($driver) {
            // On the primary: the transaction runs there, and a replica's session can differ.
            'mysql', 'mariadb' => $connection->selectOne('select @@transaction_isolation as isolation', [], false),
            'pgsql' => $connection->selectOne("select current_setting('transaction_isolation') as isolation", [], false),
            default => null,
        };
        $level = is_object($isolation) && property_exists($isolation, 'isolation') && is_string($isolation->isolation)
            ? str_replace('-', ' ', strtolower($isolation->isolation))
            : '';
        $isSupported = match ($driver) {
            // SQLite has one writer at a time and reads what it committed.
            'sqlite' => true,
            'mysql', 'mariadb' => in_array($level, ['read committed', 'repeatable read', 'serializable'], true),
            // PostgreSQL REPEATABLE READ fixes the snapshot before the first lock is granted.
            'pgsql' => in_array($level, ['read committed', 'serializable'], true),
            default => false,
        };

        if (! $isSupported) {
            throw new LogicException("SuperAdminGuard does not support the [{$driver}] connection at isolation level [{$level}]: the recount could read an older snapshot.");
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
        foreach ($activeUsers as $user) {
            // Drop process-local cache and loaded roles/permissions so the next
            // isSuperAdmin() hits the database as it stands in this transaction.
            $this->resolver->forget($user);

            if ($this->resolver->isSuperAdmin($user)) {
                return true;
            }
        }

        return false;
    }
}
