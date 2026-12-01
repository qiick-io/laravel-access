<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support\Resources;

use Illuminate\Database\Connection;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Data\ResourceGrantData;
use RuntimeException;

/** Records lifecycle writes on the same connection to test audit/mirror atomicity. */
final class PerimeterFixtureGovernance implements ResourceGrantGovernanceContract
{
    public bool $shouldRefuse = false;

    public function authorize(?string $organisationId, string $operation): int|string|null
    {
        return null;
    }

    public function assertDelegable(ResourceGrantData $grant): void {}

    public function record(Connection $database, string $operation, ?array $before, ?array $after): void
    {
        $database->table('perimeter_audit_fixtures')->insert(['operation' => $operation]);

        if ($this->shouldRefuse) {
            throw new RuntimeException('The fixture mirror is unavailable.');
        }
    }
}
