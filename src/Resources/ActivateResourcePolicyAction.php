<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Database\DatabaseManager;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\SuperAdminMutex;
use RuntimeException;

/** Publishes a reviewed registry revision after compatible readers have been deployed.
 *
 * @api
 */
final readonly class ActivateResourcePolicyAction
{
    public function __construct(
        private DatabaseManager $database,
        private ResourceRegistryService $registry,
        private ResourceGrantGovernanceContract $governance,
    ) {}

    /**
     * The product's activation policy verifies the reviewed bundle, ordinal
     * and audience changes before recording the new revision. A stale
     * compare-and-swap aborts, and incompatible readers fail closed.
     */
    public function execute(int $expectedRevision): void
    {
        $connection = $this->database->connection();
        SuperAdminMutex::assertCommittedIsolation($connection);
        $connection->transaction(function () use ($connection, $expectedRevision): void {
            SuperAdminMutex::acquire($connection);
            $this->governance->authorize(null, 'activate-registry');
            $registry = $connection->table('resource_grant_registry')->where('id', 1)->where('revision', $expectedRevision);

            if ($this->registry->revision <= $expectedRevision || $registry->update(['revision' => $this->registry->revision]) !== 1) {
                throw new RuntimeException('The resource registry revision is stale or already active.');
            }

            ResourceEpochService::advance($connection, 'registry', 'revision', 1);
            $this->governance->record($connection, 'activate-registry', ['revision' => $expectedRevision], ['revision' => $this->registry->revision]);
        });
    }
}
