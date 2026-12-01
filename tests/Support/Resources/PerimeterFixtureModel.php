<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support\Resources;

use Illuminate\Database\Eloquent\Model;
use Qiick\Access\Resources\GuardsResourcePerimeterTrait;

/** Exercises the normal protected Eloquent entry point in the engine tests. */
final class PerimeterFixtureModel extends Model
{
    use GuardsResourcePerimeterTrait;

    protected $table = 'perimeter_fixtures';
}
