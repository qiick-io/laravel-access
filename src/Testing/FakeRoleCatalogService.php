<?php

declare(strict_types=1);

namespace Qiick\Access\Testing;

use Qiick\Access\Contracts\RoleCatalogContract;

/**
 * Gives authorization tests the fleet's reserved role name without a product role catalogue.
 *
 * @api
 */
final class FakeRoleCatalogService implements RoleCatalogContract
{
    public function __construct(
        private readonly ?string $reservedRoleName = null,
    ) {}

    public function superAdminRoleName(): string
    {
        return $this->reservedRoleName ?? 'super-admin';
    }
}
