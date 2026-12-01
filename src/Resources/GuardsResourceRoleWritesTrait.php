<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Support\Collection;
use Spatie\Permission\Contracts\Role;
use Spatie\Permission\Traits\HasRoles;

/** Rejects raw role mutations before Spatie touches its pivots.
 *
 * @api
 */
trait GuardsResourceRoleWritesTrait
{
    use HasRoles {
        assignRole as private assignSpatieRole;
        removeRole as private removeSpatieRole;
        syncRoles as private syncSpatieRoles;
    }

    /** @param string|int|array<array-key, mixed>|Role|Collection<array-key, mixed>|\BackedEnum ...$roles */
    public function assignRole(...$roles): static
    {
        app(ResourceRoleWriteContextService::class)->assertHeld($this);

        return $this->assignSpatieRole(...$roles);
    }

    /** @param string|int|array<array-key, mixed>|Role|Collection<array-key, mixed>|\BackedEnum ...$role */
    public function removeRole(...$role): static
    {
        app(ResourceRoleWriteContextService::class)->assertHeld($this);

        return $this->removeSpatieRole(...$role);
    }

    /** @param string|int|array<array-key, mixed>|Role|Collection<array-key, mixed>|\BackedEnum ...$roles */
    public function syncRoles(...$roles): static
    {
        app(ResourceRoleWriteContextService::class)->assertHeld($this);

        return $this->syncSpatieRoles(...$roles);
    }
}
