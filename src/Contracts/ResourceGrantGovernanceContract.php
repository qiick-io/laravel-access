<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Illuminate\Database\Connection;
use Qiick\Access\Data\ResourceGrantData;

/** Product management policy, durable audit and synchronous rollback-mirror integration.
 *
 * @api
 */
interface ResourceGrantGovernanceContract
{
    /**
     * Verify the management policy and return the authenticated grantor key
     * (null only for a trusted provisioning path). Throw to refuse the operation.
     * The grant writer uses `create`, `provision-create` and `revoke`.
     */
    public function authorize(?string $organisationId, string $operation): int|string|null;

    /**
     * Verify fresh delegable authority under the package write lock, including
     * scope, exact dynamic references, constraints and the requested time range.
     */
    public function assertDelegable(ResourceGrantData $grant): void;

    /**
     * Persist durable evidence and any required narrowing mirror with these
     * writes. An exception rolls back the complete operation.
     * Grant `create` and `revoke` run after the row change. `prune`, `erase`
     * and `group-grant-removal` run before deletion. `instance-super-admin-bootstrap`
     * runs after the first super-admin's instance membership is written. Use the supplied connection.
     * Snapshot subjects and user attribution use public identifiers.
     *
     * @param  array<array-key, mixed>|null  $before
     * @param  array<array-key, mixed>|null  $after
     */
    public function record(Connection $database, string $operation, ?array $before, ?array $after): void;
}
