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
use Qiick\Access\Data\ResourceRelationData;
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
        private ResourceEpochService $epochs,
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
     * An ordered keyset page. Equality-indexed terms can drive a sparse
     * page. Full authorization stays in the SQL statement before LIMIT.
     *
     * @return list<int|string>
     */
    public function orderedKeys(PerimeterRequestData $request, int|string|null $after, int $pageSize): array
    {
        $resource = $this->registry->find($request->resourceType);

        if ($resource === null || $resource->fieldColumn !== null || $pageSize < 1 || $pageSize > 500
            || ! in_array($request->action, $resource->actions, true)
            || ($resource->organisationColumn === null) !== ($request->organisationId === null)) {
            return [];
        }

        $grantCandidates = null;
        $records = $this->build($request, observeActorGrants: static function (Builder $grants) use (&$grantCandidates): void {
            $grantCandidates = $grants;
        });
        $candidate = ResourcePredicateService::RECORDS;
        $key = "{$candidate}.{$resource->recordColumn}";
        $driver = $this->database->connection()->getDriverName();

        if ($after !== null) {
            $records->where($key, '>', $after);
        }

        if ($grantCandidates !== null && ($resource->pageIndexAttribute !== null || $resource->pagePrefixAttribute !== null)) {
            $page = $this->indexedPage($records, $grantCandidates, $resource, $key, $pageSize, $driver);
        } else {
            $page = $this->limitPage($records, $key, $pageSize, $driver);
        }

        /** @var list<int|string> */
        return $page->useWritePdo()->pluck('record_key')->all();
    }

    /**
     * An allow branch with no indexed requirement selects the ordinary key
     * index path. Otherwise a term-driven join selects only indexed values.
     * The choice and both authorization predicates share one SQL snapshot.
     */
    private function indexedPage(Builder $records, Builder $grants, ResourceTypeData $resource, string $key, int $size, string $driver): Builder
    {
        $database = $records->getConnection();
        $active = $grants->select(ResourcePredicateService::GRANTS.'.id')->where(ResourcePredicateService::GRANTS.'.effect', 'allow');
        $unanchored = $database->table('resource_grant_terms as access_branch')->selectRaw('1')
            ->whereIn('access_branch.grant_id', $active);
        $branches = $records->newQuery();

        foreach ([
            'equals' => [$resource->pageIndexAttribute, null, $resource->pageIndexName],
            'prefix' => [$resource->pagePrefixAttribute, $resource->pagePrefixRelation, $resource->pagePrefixIndexName],
        ] as $operator => [$name, $relation, $indexName]) {
            if ($name === null) {
                continue;
            }

            $attribute = $resource->attributes[$name];
            $anchors = $database->table('resource_grant_terms as access_anchor')->where('access_anchor.constraint_name', $name)
                ->where('access_anchor.constraint_version', $attribute->version)->where('access_anchor.operator', $operator)
                ->where('access_anchor.operand_type', $attribute->operandType);
            $unanchored->whereNotExists((clone $anchors)->whereColumn('access_anchor.grant_id', 'access_branch.grant_id')
                ->whereColumn('access_anchor.branch', 'access_branch.branch'));
            $operand = "access_anchor.value_{$attribute->operandType}";
            $values = $anchors->whereIn('access_anchor.grant_id', $active)->select("{$operand} as operand")->distinct();

            if ($resource->pagePrefixAttribute === null) {
                // Equality-only registrations use the ordered scan when a
                // branch has no registered index. It can stop at the limit
                // without sorting every match of a dense equality operand.
                $values->whereNotExists($unanchored);
            }

            $indexed = $this->indexLookup(clone $records, $resource, $values, $attribute->column, $relation, $indexName, $driver);
            $branch = $records->newQuery()->fromSub($this->limitPage($indexed, $key, $size, $driver, isTermDriven: true), 'access_indexed_page');

            if ($branches->from === null) {
                $branches = $branch;
            } else {
                $branches->union($branch);
            }
        }

        // Check the uncorrelated fallback once before touching the ordinary
        // candidate index, including on SQLite where predicate order matters.
        $ordinaryGate = $records->newQuery()->whereExists($unanchored);
        $records->wheres = [...$ordinaryGate->wheres, ...$records->wheres];
        $records->setBindings([...$ordinaryGate->getRawBindings()['where'], ...$records->getRawBindings()['where']], 'where');
        $branches->union($records->newQuery()->fromSub($this->limitPage($records, $key, $size, $driver), 'access_ordinary_page'));

        return $records->newQuery()->fromSub($branches, 'access_page')->orderBy('record_key')->limit($size);
    }

    private function indexLookup(Builder $records, ResourceTypeData $resource, Builder $values, string $column, ?ResourceRelationData $relation, ?string $indexName, string $driver): Builder
    {
        $candidate = ResourcePredicateService::RECORDS;
        $candidateTable = "{$resource->table} as {$candidate}";
        $lookup = $relation === null ? $candidateTable : "{$relation->table} as access_page_prefixes";

        if ($indexName !== null && in_array($driver, ['mysql', 'mariadb'], true)) {
            $grammar = $records->getGrammar();
            $table = $grammar->wrapTable($lookup);
            $index = $grammar->wrap($indexName);
            $lookup = new RegisteredSqlExpression("{$table} FORCE INDEX ({$index})");
        }

        $records->fromSub($values, 'access_page_values')->crossJoin($lookup);

        if ($relation === null) {
            return $records->whereColumn("{$candidate}.{$column}", 'access_page_values.operand');
        }

        $records->join($candidateTable, "{$candidate}.{$resource->recordColumn}", '=', "access_page_prefixes.{$relation->recordColumn}")
            ->whereColumn("access_page_prefixes.{$relation->scopeColumn}", 'access_page_values.operand')->distinct();

        if ($relation->organisationColumn !== null) {
            $records->whereColumn("access_page_prefixes.{$relation->organisationColumn}", "{$candidate}.{$resource->organisationColumn}");
        }

        return $records;
    }

    private function limitPage(Builder $records, string $key, int $size, string $driver, bool $isTermDriven = false): Builder
    {
        $projection = "{$key} as record_key";

        if ($isTermDriven && in_array($driver, ['mysql', 'mariadb'], true)) {
            // These engines can reorder CROSS JOIN. Start with the small
            // term relation and look up each value in the resource index.
            $qualified = $records->getGrammar()->wrap($key);
            $projection = new RegisteredSqlExpression("STRAIGHT_JOIN {$qualified} as record_key");
        } elseif ($driver === 'mysql') {
            // MySQL can materialize eligible rows before recognizing an
            // ordered LIMIT. Keep comparisons correlated to the index path.
            $qualified = $records->getGrammar()->wrap($key);
            $projection = new RegisteredSqlExpression(
                "/*+ SET_VAR(optimizer_switch='semijoin=off,materialization=off') */ {$qualified} as record_key",
            );
        }

        return $records->select($projection)->orderBy($key)->limit($size);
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

    /** @param (Closure(Builder): void)|null $observeActorGrants */
    private function build(PerimeterRequestData $request, ?Builder $candidate = null, ?Closure $observeActorGrants = null): Builder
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

        return $this->authorize($records, $request, $resource, $database, $observeActorGrants);
    }

    /** @param (Closure(Builder): void)|null $observeActorGrants */
    private function authorize(Builder $records, PerimeterRequestData $request, ResourceTypeData $resource, Connection $database, ?Closure $observeActorGrants): Builder
    {
        // Authorization reads stay read-only. Protected writes take the
        // lifecycle mutex before using a decision in their transaction.
        if ($database->transactionLevel() > 0) {
            SuperAdminMutex::assertCommittedIsolation($database);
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

        if ($database->transactionLevel() > 0) {
            $principals = array_column($chain, 'id') ?: [$actor->principalId];

            if ($actor->ceilingPrincipalId !== null) {
                $principals[] = $actor->ceilingPrincipalId;
            }

            $users = array_column($chain, 'user');
            $this->epochs->assertCurrent($database, $actor->organisationId,
                fn (): array => $this->subjects->epochSubjects($database, $actor, $principals, $users, $instant));
        }

        if ($chain === [] || in_array('ceiling', array_column($chain, 'type'), true)) {
            return $records->whereRaw('1 = 0');
        }

        $subject = $chain[0];
        $root = $chain[array_key_last($chain)];
        $requiresOwner = $actor->isDelegated || in_array($subject['type'], $this->registry->ownerRequiredTypes, true) || $subject['owner'] !== null;

        if ($requiresOwner && $root['type'] !== 'user') {
            return $records->whereRaw('1 = 0');
        }

        foreach ($chain as $link) {
            $records->whereExists($this->subjects->active($database, $link['id'], $actor->organisationId, $instant)
                ->where('owner_principal_id', $link['owner'])->where('type', $link['type'])->where('user_id', $link['user']));
        }

        $this->predicates->requestedScope($records, $resource, $request->scope);
        $this->lane($records, $request, $resource, $instant, $actor, $subject['id'], $subject['user'], $observeActorGrants);

        if ($requiresOwner && $root['id'] !== $subject['id']) {
            $human = new PerimeterActorData($root['id'], $actor->organisationId, $actor->guard, audiences: $actor->ownerAudiences);
            $this->lane($records, $request, $resource, $instant, $human, $root['id'], $root['user']);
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

    /** @param (Closure(Builder): void)|null $observeGrants */
    private function lane(Builder $records, PerimeterRequestData $request, ResourceTypeData $resource, string $instant, PerimeterActorData $actor, string $principalId, int|string|null $userId, ?Closure $observeGrants = null): void
    {
        $grants = $this->eligible($records, $request, $resource, $instant, ResourcePredicateService::GRANTS);
        $this->subjects->apply($grants, $actor, $principalId, $userId, $instant, ResourcePredicateService::GRANTS);
        $this->subjects->provenance($grants, $principalId, $request->organisationId, ResourcePredicateService::GRANTS);
        $observeGrants?->__invoke(clone $grants);
        $records->whereNotExists((clone $grants)->where('access_grant.effect', 'deny'));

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
        $records->whereNotExists((clone $profile)->where('access_grant.effect', 'deny'));
        $this->predicates->grantScope($profile, $resource);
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
        $denied = (clone $roleGrants)->where('access_selected.effect', 'deny');
        $this->predicates->grantScope($roleGrants, $resource, 'access_selected');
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

                [$key, $version] = explode('@', $reference);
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
