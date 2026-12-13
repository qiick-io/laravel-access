<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support\Resources;

use Qiick\Access\Contracts\PerimeterActorResolverContract;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\PerimeterRequestData;

/** Allows the fixture to change its verified actor between operations. */
final class PerimeterFixtureActorResolver implements PerimeterActorResolverContract
{
    public function __construct(public ?PerimeterActorData $actor = null) {}

    public function resolve(PerimeterRequestData $request): ?PerimeterActorData
    {
        return $this->actor;
    }
}
