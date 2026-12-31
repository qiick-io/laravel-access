<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use DateTimeImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Qiick\Access\Groups\UserGroup;

/** Verifies the complete authority delta for role enrollment against the current delegator.
 *
 * @api
 */
interface ResourceRoleDelegationContract
{
    /** @param list<int> $roleIds */
    public function assertRoleChange(Model&Authenticatable $subject, array $roleIds, ?string $organisationId): void;

    /**
     * Prove each affected direct and role-derived grant, including scheduled
     * memberships, before adding authority through a group. The hook runs
     * before any pivot changes, so the stored members and roles are still the
     * old ones. For `group-membership`, a non-empty `$roleIds` is the complete
     * role set the member will hold; `[]` means the roles stored at that moment,
     * including after a combined sync to an empty role set.
     *
     * @param  list<int>  $roleIds
     */
    public function assertGroupChange(UserGroup $group, string $operation, ?Authenticatable $member, array $roleIds, ?DateTimeImmutable $startsAt, ?DateTimeImmutable $expiresAt): void;

    /**
     * Verify the authoritative membership and every resource grant that the
     * new or reactivated principal would receive. The public ID identifies
     * the offboarded principal being reactivated and is null on first creation.
     */
    public function assertPrincipalActivation(Authenticatable $user, ?string $organisationId, ?string $principalPublicId): void;
}
