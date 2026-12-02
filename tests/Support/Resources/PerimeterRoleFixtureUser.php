<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support\Resources;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Qiick\Access\Groups\HasGuardedGroupAssignmentsTrait;
use Qiick\Access\Resources\GuardsResourceRoleWritesTrait;

/** Exercises package enforcement on a product user with both guarded relations. */
final class PerimeterRoleFixtureUser extends Authenticatable
{
    use GuardsResourceRoleWritesTrait;
    use HasGuardedGroupAssignmentsTrait;

    protected $table = 'users';

    public $timestamps = false;
}
