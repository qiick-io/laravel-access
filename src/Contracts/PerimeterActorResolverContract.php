<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\PerimeterRequestData;

/** Resolves a fresh verified principal and credential binding from authentication, never client input.
 *
 * @api
 */
interface PerimeterActorResolverContract
{
    /**
     * Return null for an unverified actor, a revoked credential, or a coarse
     * scope that does not cover this request. Resolve on each use and derive
     * the human owner's audiences separately from the actor's audiences.
     */
    public function resolve(PerimeterRequestData $request): ?PerimeterActorData;
}
