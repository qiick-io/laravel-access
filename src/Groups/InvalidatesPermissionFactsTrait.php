<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Model;
use Qiick\Access\EffectivePermissionResolver;

/**
 * Register invalidation on this group's concrete model, including product subclasses.
 *
 * @phpstan-require-extends Model
 *
 * @internal
 */
trait InvalidatesPermissionFactsTrait
{
    protected static function bootInvalidatesPermissionFactsTrait(): void
    {
        static::saved(EffectivePermissionResolver::flushIfResolved(...));
        static::deleted(EffectivePermissionResolver::flushIfResolved(...));
    }
}
