<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support\Resources;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use LogicException;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Resources\PerimeterSubjectsService;
use Qiick\Access\Resources\ResourcePredicateService;
use Qiick\Access\Resources\ResourceRegistryService;

/** Reference read for the direct-user fixtures using the pre-RC union and term evaluator. */
final readonly class LegacyPerimeterReadService
{
    public function __construct(
        private ResourceRegistryService $registry,
        private ResourcePredicateService $predicates,
        private PerimeterSubjectsService $subjects,
    ) {}

    public function query(PerimeterRequestData $request, PerimeterActorData $actor): Builder
    {
        $resource = $this->registry->find($request->resourceType) ?? throw new LogicException('Missing reference resource.');
        $connection = DB::connection();
        $instant = now('UTC')->format('Y-m-d H:i:s');
        $subject = $this->subjects->chain($connection, $actor->principalId, $actor->organisationId, $instant)[0]
            ?? throw new LogicException('Missing reference subject.');
        $records = $connection->table($resource->table.' as access_candidate')->select(['access_candidate.id as record_key', 'access_candidate.organisation_id as boundary_key'])
            ->where('access_candidate.organisation_id', $request->organisationId)
            ->whereExists($connection->table('resource_grant_registry')->selectRaw('1')->where('id', 1)->where('revision', $this->registry->revision))
            ->whereExists($this->subjects->active($connection, $subject['id'], $actor->organisationId, $instant)
                ->where('owner_principal_id', $subject['owner'])->where('type', $subject['type'])->where('user_id', $subject['user']));
        $this->predicates->requestedScope($records, $resource, $request->scope);

        $grants = $connection->table('resource_grants as access_grant')->selectRaw('1')
            ->where('access_grant.organisation_id', $request->organisationId)->where('access_grant.resource_type', $resource->name)
            ->where('access_grant.schema_version', 1)->whereNull('access_grant.revoked_at')
            ->where(fn (Builder $starts): Builder => $starts->whereNull('access_grant.starts_at')->orWhere('access_grant.starts_at', '<=', $instant))
            ->where(fn (Builder $expires): Builder => $expires->whereNull('access_grant.expires_at')->orWhere('access_grant.expires_at', '>', $instant))
            ->where('access_grant.action_kind', 'single')->where('access_grant.action_key', $request->action)->where('access_grant.action_version', 1);
        $this->subjects->apply($grants, $actor, $subject['id'], $subject['user'], $instant, 'access_grant');
        $this->subjects->provenance($grants, $subject['id'], $request->organisationId, 'access_grant');
        $records->whereNotExists((clone $grants)->where('access_grant.effect', 'deny'));

        $representatives = $grants->select([])->selectRaw('min(access_grant.id) as grant_id')->where('access_grant.effect', 'allow')
            ->groupBy('access_grant.scope_kind', 'access_grant.scope_public_id', 'access_grant.predicate_digest');
        $allowed = $connection->table('resource_grants as access_grant')->selectRaw('1')
            ->joinSub($representatives, 'access_live_grants', 'access_live_grants.grant_id', '=', 'access_grant.id');
        $this->predicates->grantScope($allowed, $resource);
        $this->predicates->terms($allowed, $resource);
        $records->whereExists($allowed);

        return $connection->query()->fromSub($records, 'access_authorized')->useWritePdo();
    }
}
