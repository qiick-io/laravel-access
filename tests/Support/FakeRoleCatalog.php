<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support;

use Qiick\Access\Contracts\RoleCatalogContract;

/**
 * RoleCatalogContract stub for package Testbench boots (design §3.3 required binding).
 */
final class FakeRoleCatalog implements RoleCatalogContract
{
    public function superAdminRoleName(): string
    {
        return 'super-admin';
    }
}
