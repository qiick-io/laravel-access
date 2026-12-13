<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Illuminate\Database\Connection;
use Qiick\Access\Enums\DeactivationReasonEnum;

/**
 * Synchronously retires product access mirrors when Access narrows a principal subtree.
 *
 * @api
 *
 * @phpstan-type PrincipalState array{type: string, owner_principal_id: ?string, deactivated_at: ?string, deactivation_reason: ?DeactivationReasonEnum}
 */
interface PrincipalNarrowingContract
{
    /**
     * Write through this connection while the lifecycle mutex and principal row locks
     * are held. Throw to roll back the mirror, principal and epoch changes together.
     * The snapshots are keyed by affected public ID, including owned ceilings. A
     * retry can present identical states, so implementations must be idempotent.
     *
     * @param  array<string, PrincipalState>  $before
     * @param  array<string, PrincipalState>  $after
     */
    public function narrow(Connection $connection, ?string $organisationId, array $before, array $after): void;
}
