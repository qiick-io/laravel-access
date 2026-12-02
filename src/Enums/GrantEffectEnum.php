<?php

declare(strict_types=1);

namespace Qiick\Access\Enums;

/** Effect values reserved in the grant schema. Only allow is writable in 1.0.
 *
 * @api
 */
enum GrantEffectEnum: string
{
    case Allow = 'allow';
    case Deny = 'deny';
}
