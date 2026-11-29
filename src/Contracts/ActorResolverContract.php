<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Qiick\Access\Data\ActorContextData;

/**
 * Reads only what the server bound after verifying a credential.
 * Never request input (design §3.3 / AC4).
 *
 * @api
 */
interface ActorResolverContract
{
    public function current(): ActorContextData;
}
