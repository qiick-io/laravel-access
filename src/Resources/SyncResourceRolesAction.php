<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use LogicException;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Contracts\ResourceRoleDelegationContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\ExclusiveSuperAdmin;

/** Changes live role subjects under the package's existing super-admin and resource locks.
 *
 * @api
 */
final readonly class SyncResourceRolesAction
{
    public function __construct(
        private ExclusiveSuperAdmin $superAdmins,
        private TeamContextContract $teams,
        private ActorResolverContract $actors,
        private ResourceRoleWriteContextService $roles,
        private ResourceRoleDelegationContract $delegation,
        private ResourceGrantGovernanceContract $governance,
    ) {}

    /** @param list<int> $roleIds */
    public function execute(Model&Authenticatable $subject, array $roleIds, ?string $organisationId): void
    {
        if ($this->teams->currentId() !== $organisationId || ! $subject->exists || ! method_exists($subject, 'syncRoles')
            || ! in_array(GuardsResourceRoleWritesTrait::class, class_uses_recursive($subject), true)) {
            throw new LogicException('Resource role assignment requires a persisted guarded subject in the exact team.');
        }

        $actor = $this->actors->current();
        $this->superAdmins->write($subject, function () use ($subject, $roleIds, $organisationId): void {
            $this->governance->authorize($organisationId, 'role-sync');
            $this->delegation->assertRoleChange($subject, $roleIds, $organisationId);
            $this->roles->run($subject, static function () use ($subject, $roleIds): void {
                $subject->syncRoles($roleIds);
            });
            $this->governance->record($subject->getConnection(), 'role-sync', null, [
                'organisation_id' => $organisationId,
                'role_ids' => $roleIds,
            ]);
        }, $actor->user);
    }
}
