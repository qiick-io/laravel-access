<?php

declare(strict_types=1);

namespace Qiick\Access\Events;

use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;

/**
 * Identifies the committed initial administrator and their dedicated group for audit listeners.
 *
 * @api
 */
final readonly class InstanceSuperAdminBootstrappedEvent implements ShouldDispatchAfterCommit
{
    public function __construct(
        public string $groupPublicId,
        public ?string $userPublicId,
    ) {}
}
