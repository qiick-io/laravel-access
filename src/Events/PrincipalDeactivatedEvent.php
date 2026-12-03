<?php

declare(strict_types=1);

namespace Qiick\Access\Events;

use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;
use Qiick\Access\Data\PrincipalData;
use Qiick\Access\Enums\DeactivationReasonEnum;

/**
 * Dispatched after PrincipalDirectory::deactivate() or markErased() commits,
 * including any transaction the caller wraps them in.
 * Products revoke the API keys of the principal and of every owned principal
 * in a listener (qiick/laravel-api-keys reason `owner`); the two packages stay
 * independent.
 *
 * @api
 */
final readonly class PrincipalDeactivatedEvent implements ShouldDispatchAfterCommit
{
    /**
     * @param  list<string>  $ownedIds  every principal owned directly or transitively
     */
    public function __construct(
        public PrincipalData $principal,
        public DeactivationReasonEnum $reason,
        public array $ownedIds,
    ) {}
}
