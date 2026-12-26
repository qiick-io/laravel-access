<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use LogicException;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Contracts\ResourceRoleDelegationContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\ExclusiveSuperAdmin;
use Qiick\Access\Resources\ResourceDelegationService;
use Qiick\Access\Resources\ResourceEpochService;
use Qiick\Access\Resources\ResourceGrantSnapshotService;
use Qiick\Access\Resources\ResourceRoleWriteContextService;
use Qiick\Access\SuperAdminGuard;
use Qiick\Access\SuperAdminMutex;

/** Applies group changes with live delegation, exclusivity and durable audit checks.
 *
 * @api
 */
final readonly class WriteResourceGroupAction
{
    /** @internal Resolve the service from the container. */
    public function __construct(
        private TeamContextContract $teams,
        private ActorResolverContract $actors,
        private ExclusiveSuperAdmin $exclusive,
        private SuperAdminGuard $superAdmins,
        private ResourceRoleDelegationContract $delegation,
        private ResourceGrantGovernanceContract $governance,
        private ResourceRoleWriteContextService $roles,
        private ResourceDelegationService $containment,
    ) {}

    /**
     * Scheduled windows are half-open in UTC, including membership extension.
     *
     * @api
     */
    public function addMember(UserGroup $group, Model&Authenticatable $member, ?DateTimeImmutable $startsAt = null, ?DateTimeImmutable $expiresAt = null, bool $isProvisioning = false): void
    {
        if ($startsAt !== null && $expiresAt !== null && $startsAt >= $expiresAt) {
            throw new LogicException('A resource group membership needs a nonempty window.');
        }

        $memberKey = $member->getKey();

        if (! is_int($memberKey) && ! is_string($memberKey)) {
            throw new LogicException('A resource group membership needs a persisted user.');
        }

        $this->change($group, 'group-membership', $member, [], static function (UserGroup $storedGroup) use ($memberKey, $startsAt, $expiresAt): void {
            $zone = new DateTimeZone('UTC');
            $storedGroup->members()->syncWithoutDetaching([$memberKey => [
                'starts_at' => $startsAt?->setTimezone($zone)->format('Y-m-d H:i:s'),
                'expires_at' => $expiresAt?->setTimezone($zone)->format('Y-m-d H:i:s'),
            ]]);
        }, $startsAt, $expiresAt, $isProvisioning);
    }

    /** @api */
    public function removeMember(UserGroup $group, Model&Authenticatable $member, bool $isProvisioning = false): void
    {
        $this->change($group, 'group-member-removal', $member, [], static function (UserGroup $storedGroup) use ($member): void {
            $storedGroup->members()->detach($member->getKey());
        }, isProvisioning: $isProvisioning);
    }

    /** @param list<int> $roleIds
     * @api
     */
    public function syncRoles(UserGroup $group, array $roleIds, bool $isProvisioning = false): void
    {
        $this->change($group, 'group-role-sync', null, $roleIds, static function (UserGroup $storedGroup) use ($roleIds): void {
            $storedGroup->roles()->sync($roleIds);
        }, isProvisioning: $isProvisioning);
    }

    /** @api */
    public function restore(UserGroup $group, bool $isProvisioning = false): void
    {
        $this->change($group, 'group-restore', null, [], static function (UserGroup $storedGroup): void {
            $storedGroup->restore();
        }, isProvisioning: $isProvisioning);
    }

    /** @api */
    public function delete(UserGroup $group, bool $isProvisioning = false): void
    {
        $this->change($group, 'group-delete', null, [], static function (UserGroup $storedGroup): void {
            $storedGroup->delete();
        }, isProvisioning: $isProvisioning);
    }

    public function forceDelete(UserGroup $group, bool $isProvisioning = false): void
    {
        $this->change($group, 'group-force-delete', null, [], function (UserGroup $storedGroup): void {
            $database = $storedGroup->getConnection();
            $grants = $database->table('resource_grants')->where('user_group_id', $storedGroup->getKey());
            $grants->lockForUpdate()->chunkById(100, function ($records) use ($database): void {
                foreach ($records as $record) {
                    $this->governance->record($database, 'group-grant-removal', ResourceGrantSnapshotService::governance($database, (array) $record), null);
                    $database->table('resource_grants')->where('id', $record->id)->delete();
                }
            });
            $storedGroup->forceDelete();
        }, isProvisioning: $isProvisioning);
    }

    /** @param list<int> $roleIds
     * @param  Closure(UserGroup): void  $apply
     */
    private function change(UserGroup $group, string $operation, (Model&Authenticatable)|null $newMember, array $roleIds, Closure $apply, ?DateTimeImmutable $startsAt = null, ?DateTimeImmutable $expiresAt = null, bool $isProvisioning = false): void
    {
        $connection = $group->getConnection();
        SuperAdminMutex::assertCommittedIsolation($connection);
        $isEnrolment = ! in_array($operation, ['group-delete', 'group-force-delete', 'group-member-removal'], true);
        $context = $this->actors->current();

        if (! $isEnrolment && $isProvisioning && $context->isApiActor()) {
            if ($context->credentialUuid === null || ! Str::isUuid($context->credentialUuid)) {
                throw new LogicException('An API group removal requires a verified credential.');
            }

            $actor = null;
        } else {
            $actor = $this->containment->roleWriter($context, $isProvisioning);
        }

        $connection->transaction(function () use ($group, $operation, $newMember, $roleIds, $apply, $connection, $actor, $startsAt, $expiresAt, $isProvisioning, $isEnrolment): void {
            SuperAdminMutex::acquire($connection);
            $storedGroup = $group->newQuery()->withTrashed()->whereKey($group->getKey())->lockForUpdate()->firstOrFail();

            if ($storedGroup->organisation_id !== $this->teams->currentId() || ($storedGroup->is_instance && ! $this->superAdmins->canManageSuperAdmins($actor))) {
                throw new LogicException('Resource group change is outside the authorized boundary.');
            }

            $grantor = $isEnrolment || $isProvisioning
                ? $this->containment->authorize($storedGroup->organisation_id, $operation, $isProvisioning)
                : $this->governance->authorize($storedGroup->organisation_id, $operation);
            // A membership change moves the roles of that one user only. A role
            // sync, deletion or restore moves those of every member.
            $members = $newMember === null ? [] : [$newMember];

            foreach ($newMember === null ? $storedGroup->members()->get() : [] as $member) {
                if (! $member instanceof Authenticatable) {
                    throw new LogicException('A resource group has an unrecognized member model.');
                }

                $members[] = $member;
            }

            $applyAndAudit = function () use ($storedGroup, $operation, $newMember, $roleIds, $apply, $connection, $startsAt, $expiresAt, $isEnrolment, $grantor, $isProvisioning): void {
                if ($isEnrolment) {
                    if (! $isProvisioning) {
                        $this->containment->assertGroup($connection, $storedGroup, $operation, $roleIds, $grantor);
                    }

                    $this->delegation->assertGroupChange($storedGroup, $operation, $newMember, $roleIds, $startsAt, $expiresAt);
                }

                $before = $this->snapshot($storedGroup, $newMember, $isProvisioning);
                $this->roles->run($storedGroup, static fn () => $apply($storedGroup));
                $after = $storedGroup->exists ? $this->snapshot($storedGroup, $newMember, $isProvisioning) : null;

                if ($before !== $after) {
                    if ($newMember === null) {
                        ResourceEpochService::advance($connection, $storedGroup->organisation_id, 'group', $storedGroup->id);
                    } elseif ($storedGroup->is_instance) {
                        $memberIdentity = $newMember->getAuthIdentifier();

                        if (! is_int($memberIdentity) && ! is_string($memberIdentity)) {
                            throw new LogicException('An instance membership needs a persisted user identifier.');
                        }

                        ResourceEpochService::advance($connection, null, 'instance-member', $memberIdentity);
                    } else {
                        ResourceEpochService::advanceForUser($connection, $storedGroup->organisation_id, $newMember);
                    }
                }

                $this->governance->record($connection, $operation, $before, $after);
            };
            $applyWithExclusivity = function () use ($members, $applyAndAudit, $actor, $isEnrolment): void {
                if ($members === []) {
                    $applyAndAudit();
                } elseif (! $isEnrolment && $actor === null) {
                    $this->exclusive->writeWithoutSuperAdminAuthority($members, $applyAndAudit);
                } else {
                    $this->exclusive->write($members, $applyAndAudit, $actor);
                }
            };

            if ($storedGroup->is_instance) {
                if ($this->superAdmins->wouldLeaveNoActiveSuperAdmin($applyWithExclusivity)) {
                    throw new LogicException('Resource group change would remove the last active super-admin.');
                }
            } else {
                $applyWithExclusivity();
            }
        });
    }

    /**
     * Only authorization-relevant facts go to the restricted audit sink.
     * Public identifiers keep database keys out of audit records.
     *
     * @return array<string, mixed>
     */
    private function snapshot(UserGroup $group, (Model&Authenticatable)|null $member, bool $isProvisioning): array
    {
        $roles = $group->roles();
        $roleId = $roles->getRelated()->qualifyColumn('public_id');
        $membership = $member === null ? null : $group->getConnection()->table('user_group_user')
            ->where('user_group_id', $group->getKey())->where('user_id', $member->getKey())->first(['starts_at', 'expires_at']);

        return [
            'public_id' => $group->getAttribute('public_id'),
            'organisation_id' => $group->organisation_id,
            'is_deleted' => $group->trashed(),
            'role_public_ids' => $roles->orderBy($roleId)->pluck($roleId)->all(),
            'member_public_id' => ResourceGrantSnapshotService::userPublicId($group->getConnection(), $member?->getKey()),
            'membership' => $membership === null ? null : (array) $membership,
            'is_provisioning' => $isProvisioning,
        ];
    }
}
