<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\SuperAdminGuard;

/** Products map their permission vocabulary while retaining mandatory team and instance checks.
 *
 * @api
 */
abstract class UserGroupPolicy
{
    public function __construct(
        private readonly EffectivePermissionResolver $permissions,
        private readonly TeamContextContract $teams,
        private readonly ActorResolverContract $actors,
        private readonly SuperAdminGuard $superAdmins,
    ) {}

    abstract protected function permissionFor(string $ability): string;

    final public function viewAny(?Authenticatable $actor): bool
    {
        return $this->allows($actor, 'viewAny');
    }

    final public function view(?Authenticatable $actor, UserGroup $group): bool
    {
        return $this->allows($actor, 'view', $group);
    }

    final public function create(?Authenticatable $actor): bool
    {
        return $this->allows($actor, 'create');
    }

    final public function update(?Authenticatable $actor, UserGroup $group): bool
    {
        return $this->allows($actor, 'update', $group);
    }

    final public function delete(?Authenticatable $actor, UserGroup $group): bool
    {
        return $this->allows($actor, 'delete', $group);
    }

    final public function restore(?Authenticatable $actor, UserGroup $group): bool
    {
        return $this->allows($actor, 'restore', $group);
    }

    final public function forceDelete(?Authenticatable $actor, UserGroup $group): bool
    {
        return $this->allows($actor, 'forceDelete', $group);
    }

    protected function allowsProductRules(Authenticatable $actor, string $ability, ?UserGroup $group): bool
    {
        return true;
    }

    private function allows(?Authenticatable $actor, string $ability, ?UserGroup $group = null): bool
    {
        if ($actor === null || $this->actors->current()->isApiActor()) {
            return false;
        }

        if ($group !== null) {
            if ($group->organisation_id !== $this->teams->currentId()) {
                return false;
            }

            if ($group->is_instance && ! $this->superAdmins->canManageSuperAdmins($actor)) {
                return false;
            }
        }

        return $this->permissions->hasPermission($actor, $this->permissionFor($ability), true)
            && $this->allowsProductRules($actor, $ability, $group);
    }
}
