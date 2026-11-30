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
use Throwable;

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
     * Runs `$change` in a transaction. When the instance already had an active
     * super-admin and would have none afterwards, rolls back and returns true.
     * Otherwise commits and returns false. Re-throws other failures after rollback.
     *
     * @param  callable(): mixed  $change
     *
     * @throws LogicException before `$change` runs, inside another transaction on that connection or under an unsupported isolation level
     */
    public function wouldLeaveNoActiveSuperAdmin(callable $change): bool
    {
        // The connection the active users are locked and recounted on, so the
        // rollback undoes the change where those rows live.
        $connection = $this->activeUsers->query()->getConnection();
        $this->assertFreshSnapshot($connection);
        $connection->beginTransaction();

        try {
            $hadActiveSuperAdmin = $this->hasActiveSuperAdminUnderLock();
            $change();
            $wouldLeave = $hadActiveSuperAdmin && ! $this->hasActiveSuperAdminUnderLock();

            if ($wouldLeave) {
                $connection->rollBack();

                return true;
            }

            $connection->commit();

            return false;
        } catch (Throwable $throwable) {
            $connection->rollBack();

            throw $throwable;
        }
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
            throw new LogicException('SuperAdminGuard::wouldLeaveNoActiveSuperAdmin() must open the transaction itself: inside another one, the recount could read an older snapshot.');
        }

        // A connection that is not Laravel's names no driver, so it is refused.
        $driver = $connection instanceof Connection ? $connection->getDriverName() : '';
        $isolation = match ($driver) {
            'mysql', 'mariadb' => $connection->selectOne('select @@transaction_isolation as isolation'),
            'pgsql' => $connection->selectOne("select current_setting('transaction_isolation') as isolation"),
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
     * Lock active users and their role assignments, then decide super-admin
     * from a fresh DB read (no warm resolver cache, no stale Eloquent role
     * relations). Every lock comes before the first plain read, which fixes
     * the InnoDB snapshot.
     */
    private function hasActiveSuperAdminUnderLock(): bool
    {
        /** @var Collection<int, mixed> $activeUsers */
        $activeUsers = $this->activeUsers->query()->lockForUpdate()->get();
        $activeUsers = $activeUsers->filter(static fn (mixed $user): bool => $user instanceof Authenticatable);

        foreach ($activeUsers as $user) {
            $this->resolver->lockRoleAssignments($user);
        }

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
