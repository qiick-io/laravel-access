<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Optional group source for super-admin write checks. Implement it when
 * memberships can be scheduled or the group store participates in locking.
 *
 * @api
 */
interface GroupRoleWriteSourceContract extends GroupRoleSourceContract, ListsAllGroupRolesContract
{
    /**
     * Pending instance roles, used to protect scheduled super-admin grants.
     *
     * @return list<int|string>
     */
    public function scheduledInstanceRoleIdsFor(Authenticatable $user): array;

    /**
     * Pending roles across every organisation, used for exclusivity checks.
     *
     * @return list<int|string>
     */
    public function scheduledRoleIdsFor(Authenticatable $user): array;

    /** Locks the user's group memberships in the super-admin write transaction. */
    public function lockMembershipsOf(Authenticatable $user): void;

    /**
     * Runs the callback with current, locking reads for group role lookups.
     *
     * @template TResult
     *
     * @param  Closure(): TResult  $read
     * @return TResult
     */
    public function withLockingReads(Closure $read): mixed;
}
