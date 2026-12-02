<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support\Resources;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Qiick\Access\Resources\GuardsResourcePerimeterTrait;
use Qiick\Access\Tests\Support\SpatieUser;

/** Exercises the normal protected Eloquent entry point in the engine tests. */
final class PerimeterFixtureModel extends Model
{
    use GuardsResourcePerimeterTrait;

    protected $table = 'perimeter_fixtures';

    /** @return BelongsTo<SpatieUser, $this> */
    public function fixtureUser(): BelongsTo
    {
        return $this->belongsTo(SpatieUser::class, 'id');
    }
}
