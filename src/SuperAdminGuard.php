<?php

declare(strict_types=1);

namespace Qiick\Access;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Collection;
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
 * demotions cannot both commit to zero, and recounts from the database with
 * resolver/relation caches cleared.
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
     */
    public function wouldLeaveNoActiveSuperAdmin(callable $change): bool
    {
        // The connection the active users are locked and recounted on, so the
        // rollback undoes the change where those rows live.
        $connection = $this->activeUsers->query()->getConnection();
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
     * Lock active users, then decide super-admin from a fresh DB read (no warm
     * resolver cache, no stale Eloquent role relations).
     */
    private function hasActiveSuperAdminUnderLock(): bool
    {
        /** @var Collection<int, mixed> $activeUsers */
        $activeUsers = $this->activeUsers->query()->lockForUpdate()->get();

        foreach ($activeUsers as $user) {
            if (! $user instanceof Authenticatable) {
                continue;
            }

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
