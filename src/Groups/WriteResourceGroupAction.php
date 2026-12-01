<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use LogicException;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Contracts\ResourceRoleDelegationContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\ExclusiveSuperAdmin;
use Qiick\Access\Resources\ResourceRoleWriteContextService;
use Qiick\Access\SuperAdminGuard;
use Qiick\Access\SuperAdminMutex;

/** Applies group changes with live delegation, exclusivity and durable audit checks.
 *
 * @api
 */
final readonly class WriteResourceGroupAction
{
    /** @api */
    public function __construct(
        private TeamContextContract $teams,
        private ActorResolverContract $actors,
        private ExclusiveSuperAdmin $exclusive,
        private SuperAdminGuard $superAdmins,
        private ResourceRoleDelegationContract $delegation,
        private ResourceGrantGovernanceContract $governance,
        private ResourceRoleWriteContextService $roles,
    ) {}

    /**
     * Scheduled windows are half-open in UTC, including membership extension.
     *
     * @api
     */
    public function addMember(UserGroup $group, Model&Authenticatable $member, ?DateTimeImmutable $startsAt = null, ?DateTimeImmutable $expiresAt = null): void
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
        }, $startsAt, $expiresAt);
    }

    /** @api */
    public function removeMember(UserGroup $group, Model&Authenticatable $member): void
    {
        $this->change($group, 'group-member-removal', $member, [], static function (UserGroup $storedGroup) use ($member): void {
            $storedGroup->members()->detach($member->getKey());
        });
    }

    /** @param list<int> $roleIds
     * @api
     */
    public function syncRoles(UserGroup $group, array $roleIds): void
    {
        $this->change($group, 'group-role-sync', null, $roleIds, static function (UserGroup $storedGroup) use ($roleIds): void {
            $storedGroup->roles()->sync($roleIds);
        });
    }

    /** @api */
    public function restore(UserGroup $group): void
    {
        $this->change($group, 'group-restore', null, [], static function (UserGroup $storedGroup): void {
            $storedGroup->restore();
        });
    }

    /** @api */
    public function delete(UserGroup $group): void
    {
        $this->change($group, 'group-delete', null, [], static function (UserGroup $storedGroup): void {
            $storedGroup->delete();
        });
    }

    public function forceDelete(UserGroup $group): void
    {
        $this->change($group, 'group-force-delete', null, [], function (UserGroup $storedGroup): void {
            $database = $storedGroup->getConnection();
            $grants = $database->table('resource_grants')->where('user_group_id', $storedGroup->getKey());
            $grants->lockForUpdate()->chunkById(100, function ($records) use ($database): void {
                foreach ($records as $record) {
                    $this->governance->record($database, 'group-grant-removal', (array) $record, null);
                    $database->table('resource_grants')->where('id', $record->id)->delete();
                }
            });
            $storedGroup->forceDelete();
        });
    }

    /** @param list<int> $roleIds
     * @param  Closure(UserGroup): void  $apply
     */
    private function change(UserGroup $group, string $operation, (Model&Authenticatable)|null $newMember, array $roleIds, Closure $apply, ?DateTimeImmutable $startsAt = null, ?DateTimeImmutable $expiresAt = null): void
    {
        $connection = $group->getConnection();
        SuperAdminMutex::assertCommittedIsolation($connection);
        $actor = $this->actors->current()->user;

        $connection->transaction(function () use ($group, $operation, $newMember, $roleIds, $apply, $connection, $actor, $startsAt, $expiresAt): void {
            SuperAdminMutex::acquire($connection);
            $storedGroup = $group->newQuery()->withTrashed()->whereKey($group->getKey())->lockForUpdate()->firstOrFail();

            if ($storedGroup->organisation_id !== $this->teams->currentId() || ($storedGroup->is_instance && ! $this->superAdmins->canManageSuperAdmins($actor))) {
                throw new LogicException('Resource group change is outside the authorized boundary.');
            }

            $this->governance->authorize($storedGroup->organisation_id, $operation);
            $members = $storedGroup->members()->get()->filter(static fn (Model $member): bool => $member instanceof Authenticatable)->values()->all();

            if ($newMember !== null) {
                $members[] = $newMember;
            }

            $applyAndAudit = function () use ($storedGroup, $operation, $newMember, $roleIds, $apply, $connection, $startsAt, $expiresAt): void {
                if (! in_array($operation, ['group-delete', 'group-force-delete', 'group-member-removal'], true)) {
                    $this->delegation->assertGroupChange($storedGroup, $operation, $newMember, $roleIds, $startsAt, $expiresAt);
                }

                $this->roles->run($storedGroup, static fn () => $apply($storedGroup));
                $this->governance->record($connection, $operation, null, [
                    'public_id' => $storedGroup->getAttribute('public_id'),
                    'organisation_id' => $storedGroup->organisation_id,
                ]);
            };
            $applyWithExclusivity = function () use ($members, $applyAndAudit, $actor): void {
                if ($members === []) {
                    $applyAndAudit();
                } else {
                    $this->exclusive->write(array_values($members), $applyAndAudit, $actor);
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
}
