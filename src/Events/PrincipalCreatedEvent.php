<?php

declare(strict_types=1);

namespace Qiick\Access\Events;

use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;
use Qiick\Access\Data\PrincipalData;

/**
 * Dispatched after PrincipalDirectoryContract creates a principal,
 * once the surrounding transaction commits, as PrincipalDeactivatedEvent is: a
 * listener (an audit entry, a welcome key) never sees a principal that a
 * rollback then removed (AC-c). Without a transaction it is dispatched at
 * once.
 *
 * @api
 */
final readonly class PrincipalCreatedEvent implements ShouldDispatchAfterCommit
{
    public function __construct(
        public PrincipalData $principal,
    ) {}
}
