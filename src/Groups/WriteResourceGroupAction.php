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

    /**
     * Replace the member and role sets in one guarded transaction. Existing
     * memberships retain their windows and new memberships start immediately.
     *
     * Each member key must equal the stored key exactly, compared as a
     * string, so `2` and `'2'` match but `'02'` and `'2.9'` do not. The delegation
     * hook receives the new role set for each new member.
     *
     * @param  list<int|string>  $memberKeys  Persisted keys of product users.
     * @param  list<int>  $roleKeys  Persisted keys of assignable roles.
     */
    public function syncMembershipAndRoles(UserGroup $group, array $memberKeys, array $roleKeys): void
    {
        if (! array_is_list($memberKeys) || ! array_is_list($roleKeys)
            || ! array_all($memberKeys, static fn (mixed $key): bool => is_int($key) || is_string($key))
            || ! array_all($roleKeys, static fn (mixed $key): bool => is_int($key))) {
            throw new LogicException('Group assignments require lists of persisted member and role keys.');
        }

        $this->change($group, 'group-role-sync', null, $roleKeys, static function (UserGroup $storedGroup, array $memberChanges) use ($roleKeys): void {
            if ($memberChanges['detach'] !== []) {
                $storedGroup->members()->detach($memberChanges['detach']);
            }

            if ($memberChanges['attach'] !== []) {
                $storedGroup->members()->attach($memberChanges['attach']);
            }

            $storedGroup->roles()->sync($roleKeys);
        }, memberKeys: $memberKeys);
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
     * @param  Closure(UserGroup, array{attach: list<Model&Authenticatable>, detach: array<int, Model&Authenticatable>}): void  $apply
     * @param  list<int|string>|null  $memberKeys
     */
    private function change(UserGroup $group, string $operation, (Model&Authenticatable)|null $newMember, array $roleIds, Closure $apply, ?DateTimeImmutable $startsAt = null, ?DateTimeImmutable $expiresAt = null, bool $isProvisioning = false, ?array $memberKeys = null): void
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

        $connection->transaction(function () use ($group, $operation, $newMember, $roleIds, $apply, $connection, $actor, $startsAt, $expiresAt, $isProvisioning, $isEnrolment, $memberKeys): void {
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

            if ($newMember === null) {
                $storedMembers = $storedGroup->members();

                if ($memberKeys !== null) {
                    // Sync sees every current pivot, including members hidden by a model scope.
                    $storedMembers->getQuery()->withoutGlobalScopes();
                }

                foreach ($storedMembers->get() as $member) {
                    if (! $member instanceof Authenticatable) {
                        throw new LogicException('A resource group has an unrecognized member model.');
                    }

                    $members[] = $member;
                }
            }

            [$enrolled, $removed] = $memberKeys === null ? [[], []] : $this->membershipChanges($storedGroup, $members, $memberKeys);
            $members = [...$members, ...$enrolled];
            // The pivot changes only by the users loaded and checked above. Laravel's sync()
            // compares keys loosely, so a text key such as `1` could be skipped after `01`.
            $memberChanges = ['attach' => $enrolled, 'detach' => $removed];

            $applyAndAudit = function () use ($storedGroup, $operation, $newMember, $roleIds, $apply, $connection, $startsAt, $expiresAt, $isEnrolment, $grantor, $isProvisioning, $enrolled, $removed, $memberChanges): void {
                if ($isEnrolment) {
                    if (! $isProvisioning) {
                        $this->containment->assertGroup($connection, $storedGroup, $operation, $roleIds, $grantor);
                    }

                    $this->delegation->assertGroupChange($storedGroup, $operation, $newMember, $roleIds, $startsAt, $expiresAt);
                }

                if ($enrolled !== []) {
                    $membershipGrantor = $this->containment->authorize($storedGroup->organisation_id, 'group-membership', false);
                    $this->containment->assertGroup($connection, $storedGroup, 'group-membership', [], $membershipGrantor);
                }

                if ($removed !== []) {
                    $this->governance->authorize($storedGroup->organisation_id, 'group-member-removal');
                }

                $membershipChanges = [];

                foreach (['group-membership' => $enrolled, 'group-member-removal' => $removed] as $membershipOperation => $affectedMembers) {
                    foreach ($affectedMembers as $member) {
                        if ($membershipOperation === 'group-membership') {
                            // The pivots change only after these hooks, so a new member is proved with the new role set.
                            $this->delegation->assertGroupChange($storedGroup, $membershipOperation, $member, $roleIds, null, null);
                        }
                        $membershipChanges[] = [$membershipOperation, $member, $this->snapshot($storedGroup, $member, false)];
                    }
                }

                $before = $this->snapshot($storedGroup, $newMember, $isProvisioning);
                $this->roles->run($storedGroup, static fn () => $apply($storedGroup, $memberChanges));
                $after = $storedGroup->exists ? $this->snapshot($storedGroup, $newMember, $isProvisioning) : null;

                if ($before !== $after) {
                    if ($newMember === null) {
                        ResourceEpochService::advance($connection, $storedGroup->organisation_id, 'group', $storedGroup->id);
                    } else {
                        $this->advanceMembershipEpoch($storedGroup, $newMember);
                    }
                }

                $this->governance->record($connection, $operation, $before, $after);

                foreach ($membershipChanges as [$membershipOperation, $member, $beforeMembership]) {
                    $this->advanceMembershipEpoch($storedGroup, $member);
                    $this->governance->record($connection, $membershipOperation, $beforeMembership, $this->snapshot($storedGroup, $member, false));
                }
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
     * Resolve both sides under the locked group before any grants can change.
     *
     * @param  list<Model&Authenticatable>  $members
     * @param  list<int|string>  $memberKeys
     * @return array{list<Model&Authenticatable>, array<int, Model&Authenticatable>}
     */
    private function membershipChanges(UserGroup $group, array $members, array $memberKeys): array
    {
        $existingKeys = [];

        foreach ($members as $member) {
            $key = $member->getKey();

            if (! is_int($key) && ! is_string($key)) {
                throw new LogicException('A resource group membership needs a persisted user.');
            }

            $existingKeys[] = $key;
        }
        $enrolledKeys = array_unique(array_diff($memberKeys, $existingKeys));
        $requestedKeys = array_map(strval(...), $enrolledKeys);
        $loadedKeys = [];
        $enrolled = [];

        foreach ($group->members()->getRelated()->newQuery()->whereKey($enrolledKeys)->get() as $member) {
            if (! $member instanceof Authenticatable) {
                throw new LogicException('A resource group has an unrecognized member model.');
            }

            $loadedKey = $member->getKey();

            if (! is_int($loadedKey) && ! is_string($loadedKey)) {
                throw new LogicException('A resource group membership needs a persisted user.');
            }

            $loadedKeys[] = (string) $loadedKey;
            $enrolled[] = $member;
        }

        // The query can match a key other than the one requested (an integer cast, a collation),
        // and a joining scope can return one user twice: the loaded keys must equal the request exactly.
        if (count($loadedKeys) !== count($requestedKeys) || array_diff($requestedKeys, $loadedKeys) !== []) {
            throw new LogicException('A resource group membership needs a persisted user.');
        }

        $removed = array_intersect_key($members, array_diff($existingKeys, $memberKeys));

        return [$enrolled, $removed];
    }

    private function advanceMembershipEpoch(UserGroup $group, Authenticatable $member): void
    {
        $connection = $group->getConnection();

        if (! $group->is_instance) {
            ResourceEpochService::advanceForUser($connection, $group->organisation_id, $member);

            return;
        }

        $memberIdentity = $member->getAuthIdentifier();

        if (! is_int($memberIdentity) && ! is_string($memberIdentity)) {
            throw new LogicException('An instance membership needs a persisted user identifier.');
        }

        ResourceEpochService::advance($connection, null, 'instance-member', $memberIdentity);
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
