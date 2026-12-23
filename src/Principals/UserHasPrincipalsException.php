<?php

declare(strict_types=1);

namespace Qiick\Access\Principals;

use LogicException;

/**
 * A user who still has principals cannot be deleted: principals.user_id is
 * ON DELETE RESTRICT (erasure is a job, never a cascade). Products route
 * user deletion (for example Fortify's DeleteUser) through their erasure
 * orchestrator, which runs Erasure\AccessEraser before the user row goes.
 *
 * @api
 */
final class UserHasPrincipalsException extends LogicException
{
    public static function forUser(int|string $userId): self
    {
        return new self("User [{$userId}] still has principals; delete it through the erasure orchestrator, whose AccessEraser erases and unlinks them first.");
    }
}
