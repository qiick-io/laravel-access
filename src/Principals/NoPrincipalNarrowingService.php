<?php

declare(strict_types=1);

namespace Qiick\Access\Principals;

use Illuminate\Database\Connection;
use Qiick\Access\Contracts\PrincipalNarrowingContract;

/**
 * Default for products with no separate access mirror.
 *
 * @internal
 */
final class NoPrincipalNarrowingService implements PrincipalNarrowingContract
{
    public function narrow(Connection $connection, ?string $organisationId, array $before, array $after): void {}
}
