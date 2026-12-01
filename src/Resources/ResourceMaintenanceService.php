<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Closure;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Query\Builder;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Enums\BypassReasonEnum;
use Qiick\Access\SuperAdminMutex;

/** Runs an explicitly authorized internal operation within one audited resource boundary.
 *
 * @api
 */
final readonly class ResourceMaintenanceService
{
    public function __construct(
        private DatabaseManager $database,
        private ResourceRegistryService $registry,
        private ResourceGrantGovernanceContract $governance,
    ) {}

    /**
     * The callback performs internal maintenance only. It has no user-facing
     * return value and the durable audit is recorded before the operation.
     *
     * @param  Closure(Builder): void  $work
     */
    public function withoutPerimeter(string $resourceType, ?string $organisationId, BypassReasonEnum $reason, Closure $work): void
    {
        $resource = $this->registry->find($resourceType);

        if ($resource === null || ($resource->organisationColumn === null) !== ($organisationId === null)) {
            throw new PerimeterMissingException('An audited resource operation needs its exact boundary.');
        }

        $database = $this->database->connection();
        SuperAdminMutex::assertCommittedIsolation($database);
        $database->transaction(function () use ($database, $resource, $resourceType, $organisationId, $reason, $work): void {
            SuperAdminMutex::acquire($database);
            $this->governance->authorize($organisationId, 'bypass-'.$reason->value);
            $this->governance->record($database, 'bypass', null, ['organisation_id' => $organisationId, 'resource_type' => $resourceType, 'reason' => $reason->value]);
            $records = $database->table($resource->table)->useWritePdo();

            if ($resource->organisationColumn !== null) {
                $records->where($resource->organisationColumn, $organisationId);
            }

            // A derived read relation retains the boundary even when internal
            // filters contain OR. Writes use their normal governed action.
            $work($database->query()->fromSub($records, 'access_maintenance')->useWritePdo());
        });
    }
}
