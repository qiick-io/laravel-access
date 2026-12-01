<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support\Resources;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Qiick\Access\Resources\GuardsResourceRoleWritesTrait;

/** Exercises package enforcement before Spatie touches a role pivot. */
final class PerimeterRoleFixtureUser extends Authenticatable
{
    use GuardsResourceRoleWritesTrait;

    protected $table = 'users';

    public $timestamps = false;
}
