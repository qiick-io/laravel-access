<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Session\Session;

/**
 * Server-owned identity binding for the request.
 *
 * @internal
 */
final readonly class StepUpSessionData
{
    public function __construct(
        public Authenticatable $user,
        public SessionGuard $guard,
        public Session $session,
        public string $userId,
        public string $prefix,
    ) {}
}
