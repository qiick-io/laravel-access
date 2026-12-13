<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support\Resources;

use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Resources\GuardsResourceRoleWritesTrait;

/** Exercises package enforcement on a product user with both guarded relations. */
final class PerimeterRoleFixtureUser extends Authenticatable
{
    use GuardsResourceRoleWritesTrait;

    protected $table = 'users';

    public $timestamps = false;

    /** @return BelongsToMany<UserGroup, $this> */
    public function groups(): BelongsToMany
    {
        return UserGroup::groupsFor($this);
    }
}
