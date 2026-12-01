<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Closure;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\PerimeterActorResolverContract;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\PerimeterConstraintData;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\SuperAdminMutex;
use RuntimeException;

/** Builds one primary SQL relation for every resource authorization surface.
 *
 * @api
 */
final readonly class PerimeterEvaluatorService
{
    public function __construct(
        private DatabaseManager $database,
        private ResourceRegistryService $registry,
        private PerimeterActorResolverContract $actors,
        private PerimeterSubjectsService $subjects,
        private ResourcePredicateService $predicates,
    ) {}

    public function constraintFor(PerimeterRequestData $request): PerimeterConstraintData
    {
        // Callers can add their own OR filters to this relation without reaching
        // the underlying resource table or removing a perimeter predicate.
        return new PerimeterConstraintData(fn (): Builder => $this->database->connection()->query()
            ->fromSub($this->build($request), 'access_authorized'));
    }

    public function allows(PerimeterRequestData $request, int|string $record): bool
    {
        return $this->constraintFor($request)->query()->where('record_key', $record)->exists();
    }

    /**
     * @param  list<int|string>  $records
     * @return list<int|string>
     */
    public function allowsMany(PerimeterRequestData $request, array $records): array
    {
        /** @var list<int|string> */
        return $this->constraintFor($request)->query()->whereIn('record_key', $records)->distinct()->pluck('record_key')->all();
    }

    /** @return list<int|string> */
    public function fieldsFor(PerimeterRequestData $request, int|string $record): array
    {
        $resource = $this->registry->find($request->resourceType);

        if ($resource?->fieldColumn === null) {
            return [];
        }

        /** @var list<int|string> */
        return $this->constraintFor($request)->query()->where('record_key', $record)->distinct()->pluck('field_key')->all();
    }

    /**
     * An ordered keyset page. Bound each engine's candidate index scan,
     * then apply the live SQL perimeter before taking any page rows.
     * Internal range ends are never returned or encoded into cursors.
     *
     * @return list<int|string>
     */
    public function orderedKeys(PerimeterRequestData $request, int|string|null $after, int $pageSize): array
    {
        $resource = $this->registry->find($request->resourceType);

        if ($resource === null || $resource->fieldColumn !== null || $pageSize < 1 || $pageSize > 500
            || ! in_array($request->action, $resource->actions, true)
            || ($resource->organisationColumn === null) !== ($request->organisationId === null)
            || $this->actors->resolve($request) === null) {
            return [];
        }

        $database = $this->database->connection();
        $alias = ResourcePredicateService::RECORDS;
        $column = $alias.'.'.$resource->recordColumn;

        return $database->transaction(function () use ($database, $alias, $column, $resource, $request, $after, $pageSize): array {
            SuperAdminMutex::assertCommittedIsolation($database);
            SuperAdminMutex::acquire($database);
            $keys = [];

            while (count($keys) < $pageSize) {
                $window = $database->table($resource->table.' as '.$alias)
                    ->select($column.' as window_key')->orderBy($column)->limit(max(64, min($pageSize * 4, 256)));

                if ($resource->organisationColumn !== null) {
                    $window->where($alias.'.'.$resource->organisationColumn, $request->organisationId);
                }

                $this->predicates->requestedScope($window, $resource, $request->scope);

                if ($after !== null) {
                    $window->where($column, '>', $after);
                }

                $upper = $database->query()->fromSub($window, 'access_window')->useWritePdo()->orderByDesc('window_key')->value('window_key');

                if (! is_int($upper) && ! is_string($upper)) {
                    break;
                }

                $authorized = $this->build($request)->useWritePdo()->where($column, '<=', $upper);

                if ($database->getDriverName() === 'mysql') {
                    // MySQL's semijoin materialization can read the entire
                    // relation before using this ordered range. Keep the
                    // correlated predicates on the bounded index scan.
                    $qualifiedKey = $authorized->getGrammar()->wrap($column);
                    $authorized->select(new RegisteredSqlExpression(
                        "/*+ SET_VAR(optimizer_switch='semijoin=off,materialization=off') */ {$qualifiedKey} as record_key",
                    ));
                }

                if ($after !== null) {
                    $authorized->where($column, '>', $after);
                }

                foreach ($authorized->orderBy($column)->limit($pageSize - count($keys))->pluck('record_key') as $key) {
                    if (is_int($key) || is_string($key)) {
                        $keys[] = $key;
                    }
                }

                $after = $upper;
            }

            return $keys;
        });
    }

    /**
     * The product's registered write adapter supplies one prospective SQL
     * candidate with the same typed columns as the resource relation.
     * Compare it and write the validated attributes in the same transaction.
     */
    public function allowsProspective(PerimeterRequestData $request, Builder $candidate): bool
    {
        $connection = $this->database->connection();

        if ($candidate->getConnection() !== $connection || $connection->transactionLevel() === 0) {
            throw new PerimeterMissingException('A prospective candidate requires the same write transaction.');
        }

        SuperAdminMutex::assertCommittedIsolation($connection);
        SuperAdminMutex::acquire($connection);
        $number = $connection->query()->fromSub($candidate, 'access_proposed')->useWritePdo()->count();

        return $number === 1 && $this->build($request, $candidate)->useWritePdo()->exists();
    }

    private function build(PerimeterRequestData $request, ?Builder $candidate = null): Builder
    {
        $database = $this->database->connection();
        $resource = $this->registry->find($request->resourceType);
        $recordAlias = ResourcePredicateService::RECORDS;

        if ($resource === null) {
            return $database->table('resource_grants as '.$recordAlias)->whereRaw('1 = 0')->select("{$recordAlias}.id as record_key");
        }

        $records = $candidate === null
            ? $database->table($resource->table.' as '.$recordAlias)
            : $database->query()->fromSub($candidate, $recordAlias);
        $records->select("{$recordAlias}.{$resource->recordColumn} as record_key");

        if ($resource->organisationColumn !== null) {
            $records->addSelect("{$recordAlias}.{$resource->organisationColumn} as boundary_key")
                ->where("{$recordAlias}.{$resource->organisationColumn}", $request->organisationId);
        }

        if ($resource->fieldColumn !== null) {
            $records->addSelect("{$recordAlias}.{$resource->fieldColumn} as field_key");
        }

        if (! in_array($request->action, $resource->actions, true) || ($resource->organisationColumn === null) !== ($request->organisationId === null)) {
            return $records->whereRaw('1 = 0');
        }

        $records->whereExists($database->table('resource_grant_registry')->selectRaw('1')->where('id', 1)->where('revision', $this->registry->revision));

        return $this->authorize($records, $request, $resource, $database);
    }

    private function authorize(Builder $records, PerimeterRequestData $request, ResourceTypeData $resource, Connection $database): Builder
    {
        // A primary connection can still hold an older transaction snapshot.
        // The shared lifecycle mutex detects it before a protected read.
        if ($database->transactionLevel() > 0) {
            SuperAdminMutex::assertCommittedIsolation($database);
            SuperAdminMutex::acquire($database);
        }

        $actor = $this->actors->resolve($request);

        if ($actor === null || $actor->organisationId !== $request->organisationId || ! Str::isUuid($actor->principalId)
            || ($actor->ceilingPrincipalId !== null && ! Str::isUuid($actor->ceilingPrincipalId))
            || ($actor->ceilingPrincipalId !== null) !== $actor->isCredential) {
            return $records->whereRaw('1 = 0');
        }

        // Use the same UTC instant for all inclusive-start, exclusive-end tests.
        $instant = now('UTC')->format('Y-m-d H:i:s');
        $chain = $this->subjects->chain($database, $actor->principalId, $actor->organisationId, $instant);

        if ($chain === [] || in_array('ceiling', array_column($chain, 'type'), true)) {
            return $records->whereRaw('1 = 0');
        }

        $subject = $chain[0];
        $root = $chain[array_key_last($chain)];
        $requiresOwner = $actor->isDelegated || in_array($subject['type'], $this->registry->ownerRequiredTypes, true) || $subject['owner'] !== null;

        if ($requiresOwner && ($root['type'] !== 'user' || $root['user'] === null)) {
            return $records->whereRaw('1 = 0');
        }

        foreach ($chain as $link) {
            $records->whereExists($this->subjects->active($database, $link['id'], $actor->organisationId, $instant)
                ->where('owner_principal_id', $link['owner'])->where('type', $link['type'])->where('user_id', $link['user']));
        }

        $this->predicates->requestedScope($records, $resource, $request->scope);
        $this->lane($records, $request, $resource, $instant, function (Builder $grants) use ($actor, $subject, $instant): void {
            $this->subjects->apply($grants, $actor, $subject['id'], $subject['user'], $instant, ResourcePredicateService::GRANTS);
        }, $subject['id']);

        if ($requiresOwner && $root['id'] !== $subject['id']) {
            $human = new PerimeterActorData($root['id'], $actor->organisationId, $actor->guard);
            $this->lane($records, $request, $resource, $instant, function (Builder $grants) use ($human, $root, $instant): void {
                $this->subjects->apply($grants, $human, $root['id'], $root['user'], $instant, ResourcePredicateService::GRANTS);
            }, $root['id']);
        }

        if ($actor->ceilingPrincipalId !== null) {
            $this->verifyLocalCredential($records, $actor, $instant, $actor->ceilingPrincipalId);
            $this->credential($records, $request, $resource, $actor, $requiresOwner ? $root['id'] : null, $instant, $actor->ceilingPrincipalId);
        }

        if ($resource->parentType !== null) {
            $parent = $this->registry->find($resource->parentType);

            if ($parent === null || $parent->parentType !== null || ! in_array($request->action, $parent->actions, true)) {
                return $records->whereRaw('1 = 0');
            }

            $parentRequest = new PerimeterRequestData($parent->name, $request->action, $request->organisationId, $request->scope);
            $records->whereIn("access_candidate.{$resource->recordColumn}", $this->build($parentRequest)->select("access_candidate.{$parent->recordColumn}"));
        }

        return $records;
    }

    private function verifyLocalCredential(Builder $records, PerimeterActorData $actor, string $instant, string $ceiling): void
    {
        $credential = $actor->localCredential;

        if ($credential === null) {
            return;
        }

        if (($credential->organisationColumn === null) !== ($actor->organisationId === null)) {
            $records->whereRaw('1 = 0');

            return;
        }

        $verified = $records->getConnection()->table($credential->table)->selectRaw('1')
            ->where($credential->idColumn, $credential->credentialId)
            ->where($credential->versionColumn, $credential->version)->where($credential->ceilingColumn, $ceiling)
            ->whereNull($credential->revokedColumn)->where(function (Builder $window) use ($credential, $instant): void {
                $window->whereNull($credential->expiresColumn)->orWhere($credential->expiresColumn, '>', $instant);
            });

        if ($credential->organisationColumn !== null) {
            $verified->where($credential->organisationColumn, $actor->organisationId);
        }

        $records->whereExists($verified);
    }

    /** @param Closure(Builder): void $selectSubject */
    private function lane(Builder $records, PerimeterRequestData $request, ResourceTypeData $resource, string $instant, Closure $selectSubject, string $principalId): void
    {
        $grants = $this->eligible($records, $request, $resource, $instant, ResourcePredicateService::GRANTS);
        $selectSubject($grants);
        $this->subjects->provenance($grants, $principalId, $request->organisationId, ResourcePredicateService::GRANTS);
        $deny = (clone $grants)->where('access_grant.effect', 'deny');
        $this->predicates->grantScope($deny, $resource);
        $records->whereNotExists($deny);

        // Select applicable subject witnesses before evaluating candidate
        // terms. Identical whole predicates shared by several roles or groups
        // need only one representative, without a PHP grant list or axis union.
        $representatives = $grants->select([])->selectRaw('min(access_grant.id) as grant_id')->where('access_grant.effect', 'allow')
            ->groupBy('access_grant.scope_kind', 'access_grant.scope_public_id', 'access_grant.predicate_digest');
        $allowed = $records->getConnection()->table('resource_grants as access_grant')->selectRaw('1')
            ->joinSub($representatives, 'access_live_grants', 'access_live_grants.grant_id', '=', 'access_grant.id');
        $this->predicates->grantScope($allowed, $resource);
        $this->predicates->terms($allowed, $resource);
        $records->whereExists($allowed);
    }

    private function credential(Builder $records, PerimeterRequestData $request, ResourceTypeData $resource, PerimeterActorData $actor, ?string $owner, string $instant, string $ceiling): void
    {
        $database = $records->getConnection();

        if (! $database instanceof Connection) {
            throw new RuntimeException('An Access perimeter requires a Laravel SQL connection.');
        }

        $records->whereExists($this->subjects->active($database, $ceiling, $actor->organisationId, $instant)->where('type', 'ceiling')
            ->whereNull('user_id')->where('owner_principal_id', $owner));
        $profile = $this->eligible($records, $request, $resource, $instant, ResourcePredicateService::GRANTS)
            ->where('access_grant.subject_kind', 'principal')->where('access_grant.principal_id', $ceiling);
        $this->subjects->provenance($profile, $ceiling, $actor->organisationId, ResourcePredicateService::GRANTS);
        $this->predicates->grantScope($profile, $resource);
        $records->whereNotExists((clone $profile)->where('access_grant.effect', 'deny'));
        $hasRoleBinding = $database->table('resource_grant_terms')->useWritePdo()->where('constraint_name', 'access.role-binding')
            ->whereIn('grant_id', $database->table('resource_grants')->select('id')->where('principal_id', $ceiling)
                ->where('resource_type', $resource->name)->whereNull('revoked_at'))->exists();

        if ($hasRoleBinding) {
            $this->selectedRole($profile, $actor, $request, $resource, $instant, $ceiling);
        }

        $this->predicates->terms($profile, $resource, hasVerifiedRoleBinding: $hasRoleBinding);

        $records->where(function (Builder $ceilings) use ($profile, $owner, $actor, $ceiling, $instant, $request): void {
            $ceilings->whereExists($profile->where('access_grant.effect', 'allow'));

            if ($owner !== null) {
                $sameBoundary = $ceilings->getConnection()->table('resource_grants as owner_ceiling')->selectRaw('1')
                    ->where('organisation_id', $actor->organisationId)->where('principal_id', $ceiling)
                    ->where('resource_type', ResourceRegistryService::OWNER_EQUIVALENT)->where('action_kind', 'single')
                    ->where('action_key', ResourceRegistryService::FOLLOW_OWNER)->where('action_version', 1)
                    ->where('scope_kind', 'boundary')->where('schema_version', 1)->whereNull('revoked_at')
                    ->where('subject_kind', 'principal');
                $this->window($sameBoundary, 'owner_ceiling', $instant);
                $this->subjects->provenance($sameBoundary, $ceiling, $request->organisationId, 'owner_ceiling');
                $ceilings->orWhereExists($sameBoundary->where('effect', 'allow'));
            }
        });

        $unsupported = $database->table('resource_grants as access_reserved_ceiling')->selectRaw('1')
            ->where('organisation_id', $actor->organisationId)->where('principal_id', $ceiling)
            ->where('resource_type', ResourceRegistryService::OWNER_EQUIVALENT)->where('effect', 'deny')->whereNull('revoked_at');
        $this->window($unsupported, 'access_reserved_ceiling', $instant);
        $records->whereNotExists($unsupported);
    }

    private function selectedRole(Builder $profile, PerimeterActorData $actor, PerimeterRequestData $request, ResourceTypeData $resource, string $instant, string $ceiling): void
    {
        $binding = $profile->getConnection()->table('resource_grant_terms as access_bound_role')
            ->whereColumn('access_bound_role.grant_id', 'access_grant.id')
            ->where('access_bound_role.constraint_name', 'access.role-binding')->selectRaw('1');
        $roleGrants = $this->eligible($profile, $request, $resource, $instant, 'access_selected')
            ->where('access_selected.subject_kind', 'role');
        $roleGrants->whereExists($this->subjects->role($roleGrants, $actor, 'access_selected')
            ->whereExists((clone $binding)->where('access_bound_role.constraint_version', 1)
                ->where('access_bound_role.operator', 'equals')->where('access_bound_role.operand_type', 'uuid')
                ->whereColumn('access_bound_role.value_uuid', 'access_roles.public_id')));
        $this->subjects->provenance($roleGrants, $ceiling, $actor->organisationId, 'access_selected');
        $this->predicates->grantScope($roleGrants, $resource, 'access_selected');
        $denied = (clone $roleGrants)->where('access_selected.effect', 'deny');
        $this->predicates->terms($roleGrants, $resource, alias: 'access_selected');
        $profile->where(function (Builder $role) use ($binding, $roleGrants, $denied): void {
            $role->whereNotExists($binding)->orWhere(function (Builder $bound) use ($roleGrants, $denied): void {
                $bound->whereNotExists($denied)->whereExists($roleGrants->where('access_selected.effect', 'allow'));
            });
        });
    }

    private function eligible(Builder $records, PerimeterRequestData $request, ResourceTypeData $resource, string $instant, string $alias): Builder
    {
        $database = $records->getConnection();
        $grants = $database->table('resource_grants as '.$alias)->selectRaw('1')
            ->where("{$alias}.organisation_id", $request->organisationId)->where("{$alias}.resource_type", $resource->name)
            ->where("{$alias}.schema_version", 1)->whereNull("{$alias}.revoked_at");
        $this->window($grants, $alias, $instant);
        $grants->where(function (Builder $actions) use ($resource, $request, $alias): void {
            $actions->where(function (Builder $single) use ($request, $alias): void {
                $single->where("{$alias}.action_kind", 'single')->where("{$alias}.action_key", $request->action)->where("{$alias}.action_version", 1);
            });

            foreach ($resource->bundles as $reference => $members) {
                if (! in_array($request->action, $members, true)) {
                    continue;
                }

                [$key, $version] = explode('@', $reference, 2);
                $actions->orWhere(function (Builder $bundle) use ($key, $version, $alias): void {
                    $bundle->where("{$alias}.action_kind", 'bundle')->where("{$alias}.action_key", $key)->where("{$alias}.action_version", (int) $version);
                });
            }
        });

        return $grants;
    }

    private function window(Builder $query, string $alias, string $instant): void
    {
        $query->where(function (Builder $starts) use ($alias, $instant): void {
            $starts->whereNull("{$alias}.starts_at")->orWhere("{$alias}.starts_at", '<=', $instant);
        })->where(function (Builder $expires) use ($alias, $instant): void {
            $expires->whereNull("{$alias}.expires_at")->orWhere("{$alias}.expires_at", '>', $instant);
        });
    }
}
