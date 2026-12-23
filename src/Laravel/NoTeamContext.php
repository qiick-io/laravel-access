<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Qiick\Access\Contracts\TeamContextContract;

/**
 * Default TeamContextContract when Spatie teams are off.
 * switchTo is a no-op: there is no organisation id to track. With
 * permission.teams on, boot refuses this default: bind SpatieTeamContext.
 *
 * @api
 */
final class NoTeamContext implements TeamContextContract
{
    public function currentId(): string|int|null
    {
        return null;
    }

    public function switchTo(string|int|null $id): void
    {
        // Teams disabled: ignore the call so product middleware can stay uniform.
    }
}
