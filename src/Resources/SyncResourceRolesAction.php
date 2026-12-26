<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphToMany;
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
    /** @internal Resolve the service from the container. */
    public function __construct(
        private ExclusiveSuperAdmin $superAdmins,
        private TeamContextContract $teams,
        private ActorResolverContract $actors,
        private ResourceRoleWriteContextService $roles,
        private ResourceRoleDelegationContract $delegation,
        private ResourceGrantGovernanceContract $governance,
        private ResourceDelegationService $containment,
    ) {}

    /** @param list<int> $roleIds */
    public function execute(Model&Authenticatable $subject, array $roleIds, ?string $organisationId, bool $isProvisioning = false): void
    {
        if ($this->teams->currentId() !== $organisationId || ! $subject->exists || ! method_exists($subject, 'syncRoles')
            || ! in_array(GuardsResourceRoleWritesTrait::class, class_uses_recursive($subject), true)) {
            throw new LogicException('Resource role assignment requires a persisted guarded subject in the exact team.');
        }

        $actor = $this->containment->roleWriter($this->actors->current(), $isProvisioning);
        $this->superAdmins->write($subject, function () use ($subject, $roleIds, $organisationId, $isProvisioning): void {
            $grantor = $this->containment->authorize($organisationId, 'role-sync', $isProvisioning);
            $relations = $this->roleRelation($subject);
            $column = $relations->getRelated()->qualifyColumn('public_id');
            $before = $relations->orderBy($column)->pluck($column)->all();

            if (! $isProvisioning) {
                $added = array_diff($roleIds, $relations->allRelatedIds()->all());
                $this->containment->assertRoles($subject->getConnection(), $organisationId, $added, $grantor);
            }

            $this->delegation->assertRoleChange($subject, $roleIds, $organisationId);
            $this->roles->run($subject, static function () use ($subject, $roleIds): void {
                $subject->syncRoles($roleIds);
            });
            $subjectContext = ['organisation_id' => $organisationId,
                'subject_public_id' => ResourceGrantSnapshotService::userPublicId($subject->getConnection(), $subject->getKey()),
                'is_provisioning' => $isProvisioning];
            $after = $this->roleRelation($subject)->orderBy($column)->pluck($column)->all();

            if ($before !== $after) {
                ResourceEpochService::advanceForUser($subject->getConnection(), $organisationId, $subject);
            }

            $this->governance->record($subject->getConnection(), 'role-sync',
                [...$subjectContext, 'role_public_ids' => $before],
                [...$subjectContext, 'role_public_ids' => $after],
            );
        }, $actor);
    }

    /** @template SubjectType of Model
     * @param  SubjectType  $subject
     * @return MorphToMany<Model, SubjectType>
     */
    private function roleRelation(Model $subject): MorphToMany
    {
        $relation = method_exists($subject, 'roles') ? $subject->roles() : null;

        if (! $relation instanceof MorphToMany) {
            throw new LogicException('A guarded resource role requires the Spatie role relation.');
        }

        return $relation;
    }
}
