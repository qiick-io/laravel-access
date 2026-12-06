<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Qiick\Access\Contracts\TeamContextContract;
use Spatie\Permission\PermissionRegistrar;

/**
 * TeamContextContract backed by Spatie's permissions team id (C29).
 * switchTo sets the team id, clears Spatie's in-memory permission collection, unsets the
 * actor user's roles/permissions relations (AccessContext owner when bound,
 * otherwise the default guard user), and flushes the package resolver cache.
 * AccessServiceProvider wires that flush; it never clears the bound actor.
 *
 * Products that enable teams must set permission.team_foreign_key to
 * organisation_id, the fleet core schema's team column.
 *
 * @api
 */
final class SpatieTeamContext implements TeamContextContract
{
    /**
     * The flush drops every resolver entry, not only the actor's: a warm entry
     * for any user would otherwise outlive a switch away from its team and back.
     * Required, so a hand-built instance cannot silently skip it (C29); the
     * container binding in AccessServiceProvider wires the resolver flush.
     *
     * @param  Closure(): void  $flushResolvedPermissions
     */
    public function __construct(
        private readonly PermissionRegistrar $registrar,
        private readonly AuthFactory $auth,
        private readonly Closure $flushResolvedPermissions,
    ) {}

    public function currentId(): string|int|null
    {
        return $this->registrar->getPermissionsTeamId();
    }

    public function switchTo(string|int|null $id): void
    {
        $this->registrar->setPermissionsTeamId($id);
        $this->registrar->clearPermissionsCollection();

        ($this->flushResolvedPermissions)();

        $user = $this->resolveActorUser();

        if ($user === null) {
            return;
        }

        if (method_exists($user, 'unsetRelation')) {
            $user->unsetRelation('roles');
            $user->unsetRelation('permissions');
        }
    }

    /**
     * Prefer the verified AccessContext owner over the default guard, so an
     * API actor (or Gate::forUser path that entered the actor) is cleared.
     */
    private function resolveActorUser(): ?Authenticatable
    {
        $bound = AccessContext::current();

        if ($bound?->user !== null) {
            return $bound->user;
        }

        return $this->auth->guard()->user();
    }
}
