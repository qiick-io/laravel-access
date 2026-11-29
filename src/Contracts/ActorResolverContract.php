<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Qiick\Access\Data\ActorContextData;

/**
 * Reads only what the server bound after verifying a credential.
 * Never request input.
 *
 * @api
 */
interface ActorResolverContract
{
    public function current(): ActorContextData;
}
