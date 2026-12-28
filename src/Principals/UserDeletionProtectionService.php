<?php

declare(strict_types=1);

namespace Qiick\Access\Principals;

use Illuminate\Support\Facades\Event;

/**
 * Installs principal-aware Eloquent user deletion protection during application boot.
 *
 * @api
 */
final class UserDeletionProtectionService
{
    private function __construct() {}

    /** Products owning the principals migration call this once during boot. Repeated calls are safe. */
    public static function register(): void
    {
        $application = app();

        if ($application->bound(self::class)) {
            return;
        }

        Event::listen('eloquent.deleting: *', (new UserDeletionGuard)(...));
        $application->instance(self::class, new self);
    }
}
