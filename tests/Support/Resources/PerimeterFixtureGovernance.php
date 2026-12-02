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

    public int|string|null $grantor = null;

    /** @var list<string> */
    public array $authorizations = [];

    /** @var list<ResourceGrantData> */
    public array $delegationChecks = [];

    /** @var list<array{operation: string, before: ?array<array-key, mixed>, after: ?array<array-key, mixed>}> */
    public array $snapshots = [];

    public function authorize(?string $organisationId, string $operation): int|string|null
    {
        $this->authorizations[] = $operation;

        return $this->grantor;
    }

    public function assertDelegable(ResourceGrantData $grant): void
    {
        $this->delegationChecks[] = $grant;
    }

    public function record(Connection $database, string $operation, ?array $before, ?array $after): void
    {
        $database->table('perimeter_audit_fixtures')->insert(['operation' => $operation]);

        if ($this->shouldRefuse) {
            throw new RuntimeException('The fixture mirror is unavailable.');
        }

        $this->snapshots[] = ['operation' => $operation, 'before' => $before, 'after' => $after];
    }
}
