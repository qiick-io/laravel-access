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
use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceRelationData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\SuperAdminMutex;
use RuntimeException;

/** Builds one primary SQL relation for every resource authorization surface.
 *
 * @api
 */
final readonly class PerimeterEvaluatorService
{
    private const string PAGE_GRANTS = 'access_page_grants';

    public function __construct(
        private DatabaseManager $database,
        private ResourceRegistryService $registry,
        private PerimeterActorResolverContract $actors,
        private PerimeterSubjectsService $subjects,
        private ResourcePredicateService $predicates,
        private ResourceEpochService $epochs,
        private ?PerimeterMemoService $memo = null,
    ) {}

    /** A named candidate relation selects a registered subset of the same resource type and policy. */
    public function constraintFor(PerimeterRequestData $request, ?string $candidate = null): PerimeterConstraintData
    {
        $table = null;

        if ($candidate !== null) {
            $table = $this->registry->find($request->resourceType)?->candidateTables[$candidate]
                ?? throw new PerimeterMissingException('The read candidate is not registered for this resource type.');
        }

        // Callers can add their own OR filters to this relation without reaching
        // the underlying resource table or removing a perimeter predicate.
        $constraint = fn (): PerimeterConstraintData => new PerimeterConstraintData(function () use ($request, $table): Builder {
            $authorized = $this->database->connection()->query()
                ->fromSub($this->build($request, candidateTable: $table, hasUnrestrictedFastPath: true, isParentJoined: true), 'access_authorized');
            $parentType = $this->registry->find($request->resourceType)?->parentType;
            $parent = $parentType === null ? null : $this->registry->find($parentType);

            // Joined beside the child rather than nested in it, so SQLite
            // before 3.46 (fixed parser stack) fits a parent perimeter inside
            // host subqueries. A caller's OR filter cannot remove a join. An
            // unknown parent already empties the child perimeter.
            if ($parent !== null) {
                $authorized->select('access_authorized.*')->joinSub(
                    $this->parentRecords($request, $parent)->distinct(), 'access_parent', 'access_parent.parent_key', '=', 'access_authorized.record_key',
                );
            }

            return $authorized;
        });

        return $this->memo?->constraint($request, $candidate, $constraint) ?? $constraint();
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
        $hasPageIndex = $resource->pageIndexAttribute !== null || $resource->pagePrefixAttribute !== null
            || array_any($resource->attributes, static fn (ResourceAttributeData $attribute): bool => $attribute->pageIndexName !== null);
        $observe = $hasPageIndex ? static function (Builder $grants) use (&$grantCandidates): void {
            $grantCandidates = $grants;
        } : null;
        $records = $this->build($request, observeActorGrants: $observe);
        $candidate = ResourcePredicateService::RECORDS;
        $key = "{$candidate}.{$resource->recordColumn}";
        $driver = $this->database->connection()->getDriverName();

        if ($after !== null) {
            $records->where($key, '>', $after);
        }

        if ($grantCandidates !== null) {
            $page = $this->indexedPage($records, $resource, $request->organisationId, $after, $key, $pageSize, $driver);
            // Share the live grant ids across all candidate lookups in this statement.
            $grammar = $page->getGrammar();
            $grantTable = $grammar->wrapTable(self::PAGE_GRANTS);
            $pageTable = $grammar->wrapTable('access_page');
            $statement = new RegisteredSqlExpression("(with {$grantTable} as ({$grantCandidates->toSql()}) {$page->toSql()}) as {$pageTable}");
            $page = $records->newQuery()->from($statement)
                ->addBinding([...$grantCandidates->getBindings(), ...$page->getBindings()], 'from')->orderBy('record_key');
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
    private function indexedPage(Builder $records, ResourceTypeData $resource, ?string $boundary, int|string|null $after, string $key, int $size, string $driver): Builder
    {
        $database = $records->getConnection();
        $grantIds = $database->table(self::PAGE_GRANTS)->select('id')->where('effect', GrantEffectEnum::Allow->value);
        $unanchored = $database->table('resource_grant_terms as access_branch')->selectRaw('1')
            ->whereIn('access_branch.grant_id', $grantIds);
        $branches = $records->newQuery();
        $equalities = array_filter(
            $resource->attributes,
            static fn (ResourceAttributeData $attribute, string $name): bool => in_array('equals', $attribute->operators, true)
                && ($name === $resource->pageIndexAttribute || $attribute->pageIndexName !== null),
            ARRAY_FILTER_USE_BOTH,
        );
        $indexedEquality = $database->table('resource_grant_terms as access_equality')->selectRaw('1')
            ->whereColumn('access_equality.grant_id', 'access_anchor.grant_id')
            ->whereColumn('access_equality.branch', 'access_anchor.branch')
            ->where('access_equality.operator', 'equals')
            ->where(static function (Builder $conditions) use ($equalities): void {
                foreach ($equalities as $name => $attribute) {
                    $conditions->orWhere(static fn (Builder $term): Builder => $term->where([
                        'access_equality.constraint_name' => $name,
                        'access_equality.constraint_version' => $attribute->version,
                        'access_equality.operand_type' => $attribute->operandType,
                    ]));
                }
            });

        foreach ($resource->attributes as $name => $attribute) {
            if ($attribute->relation !== null || $attribute->compiler !== null) {
                continue;
            }

            $operators = array_intersect(['at_most', 'at_least', 'prefix'], $attribute->operators);

            if (isset($equalities[$name])) {
                $operators[] = 'equals';
            }

            foreach ($operators as $operator) {
                $anchors = $database->table('resource_grant_terms as access_anchor')->where('access_anchor.constraint_name', $name)
                    ->where('access_anchor.constraint_version', $attribute->version)->where('access_anchor.operator', $operator)
                    ->where('access_anchor.operand_type', $attribute->operandType);
                $unanchored->whereNotExists((clone $anchors)->whereColumn('access_anchor.grant_id', 'access_branch.grant_id')
                    ->whereColumn('access_anchor.branch', 'access_branch.branch'));
                $operand = "access_anchor.value_{$attribute->operandType}";
                $values = $anchors->whereIn('access_anchor.grant_id', $grantIds)->select("{$operand} as operand")->distinct();

                if ($operator !== 'equals' && $equalities !== []) {
                    // Every row allowed by this branch must satisfy its indexed equality requirement.
                    $values->whereNotExists($indexedEquality);
                }

                $relation = $name === $resource->pagePrefixAttribute && $operator === 'prefix' ? $resource->pagePrefixRelation : null;
                $indexName = $relation !== null ? $resource->pagePrefixIndexName
                    : ($attribute->pageIndexName ?? ($name === $resource->pageIndexAttribute ? $resource->pageIndexName : null));

                if ($operator === 'prefix' && $relation === null) {
                    $prefix = $this->prefixRange(clone $records, $resource, $boundary, $after, $values, $attribute->column, $driver);
                    $pages = [$driver === 'pgsql' ? $prefix->limit($size) : $this->limitPage($prefix, $key, $size, $driver, isTermDriven: $driver === 'mariadb')];
                } elseif ($driver === 'pgsql' && $relation === null) {
                    if ($operator !== 'equals') {
                        $values = $this->ordinalValues($values, $attribute, $operator);
                    }

                    $pages = [$this->lateralPage($records, $resource, $values, $attribute->column, $boundary, $after, $size)];
                } elseif ($relation !== null) {
                    $indexed = $this->indexLookup(clone $records, $resource, $values, $attribute->column, $relation, $indexName, $driver);
                    $pages = [$this->limitPage($indexed, $key, $size, $driver, isTermDriven: true)];
                } elseif ($operator === 'equals') {
                    $pages = $this->equalityPages($records, $resource, $values, $attribute->column, $indexName, $key, $size, $driver);
                } else {
                    $indexed = $this->indexLookup(clone $records, $resource, $this->ordinalValues($values, $attribute, $operator), $attribute->column, null, $indexName, $driver);
                    $pages = [$this->limitPage($indexed, $key, $size, $driver, isTermDriven: true)];
                }

                foreach ($pages as $page) {
                    $branch = $records->newQuery()->fromSub($page, 'access_indexed_page');

                    if ($branches->from === null) {
                        $branches = $branch;
                    } else {
                        $branches->union($branch);
                    }
                }
            }
        }

        // Check the uncorrelated fallback once before touching the ordinary
        // candidate index, including on SQLite where predicate order matters.
        $ordinaryGate = $records->newQuery()->whereExists($unanchored);
        $this->prependFilters($records, $ordinaryGate);
        $branches->union($records->newQuery()->fromSub($this->limitPage($records, $key, $size, $driver), 'access_ordinary_page'));

        return $records->newQuery()->fromSub($branches, 'access_page_candidates')->orderBy('record_key')->limit($size);
    }

    /** A single equality value can stream keys from the composite index without sorting dense matches.
     *
     * @return list<Builder>
     */
    private function equalityPages(Builder $records, ResourceTypeData $resource, Builder $values, string $column, ?string $indexName, string $key, int $size, string $driver): array
    {
        $multiple = $records->newQuery()->fromSub($values, 'access_multiple_values')->selectRaw('1')->offset(1)->limit(1);
        $attribute = ResourcePredicateService::RECORDS.'.'.$column;
        $single = (clone $records)->orderBy($attribute);

        if ($driver === 'mariadb' && $indexName !== null) {
            // With a scalar operand and ORDER BY, MariaDB can prefer a dense primary-key scan.
            $single->forceIndex($indexName);
        }

        $filter = $records->newQuery()->where($attribute, '=', (clone $values)->limit(1))
            ->whereNotExists($multiple);
        $this->prependFilters($single, $filter);
        $activeValues = $records->newQuery()->fromSub($values, 'access_operands')->select('operand')->whereExists($multiple);
        $indexed = $this->indexLookup(clone $records, $resource, $activeValues, $column, null, $indexName, $driver);

        return [$this->limitPage($single, $key, $size, $driver), $this->limitPage($indexed, $key, $size, $driver, isTermDriven: true)];
    }

    /** Stream each value in index order and authorize each key before counting it toward the limit. */
    private function lateralPage(Builder $records, ResourceTypeData $resource, Builder $values, string $column, ?string $boundary, int|string|null $after, int $size): Builder
    {
        $candidate = ResourcePredicateService::RECORDS;
        $attribute = "{$candidate}.{$column}";
        $key = "{$candidate}.{$resource->recordColumn}";
        // Keep the ordered lookup separate from authorization, even when the planner underestimates matches.
        $lookup = $records->newQuery()->from("{$resource->table} as {$candidate}")
            ->whereColumn($attribute, '>=', 'access_page_values.operand')->whereColumn($attribute, '<=', 'access_page_values.operand')
            ->select(["{$key} as record_key", "{$attribute} as operand"])->orderBy($attribute)->orderBy($key)->offset(0);

        if ($resource->organisationColumn !== null) {
            $lookup->where("{$candidate}.{$resource->organisationColumn}", $boundary);
        }

        if ($after !== null) {
            $lookup->where($key, '>', $after);
        }

        $perValue = $this->proveLookup($records, $lookup, $key)->orderBy('access_lookup.operand')->orderBy('access_lookup.record_key')->limit($size);

        return $records->newQuery()->fromSub($values, 'access_page_values')
            ->joinLateral($perValue, 'access_value_page')
            ->select('access_value_page.record_key')->distinct()->orderBy('record_key')->limit($size);
    }

    /** The correlated limit prevents PostgreSQL from sorting all authorized rows before applying the page limit. */
    private function proveLookup(Builder $records, Builder $lookup, string $key): Builder
    {
        $proof = (clone $records)->whereColumn($key, 'access_lookup.record_key')->select(new RegisteredSqlExpression('1'))->limit(1);

        return $records->newQuery()->fromSub($lookup, 'access_lookup')->joinLateral($proof, 'access_proof')->select('access_lookup.record_key');
    }

    /** Convert a finite ordinal bound into the candidate values it covers. */
    private function ordinalValues(Builder $values, ResourceAttributeData $attribute, string $operator): Builder
    {
        $levels = $operator === 'at_most' ? $attribute->order : array_reverse($attribute->order);
        $ranked = $values->newQuery()->selectRaw('? as operand', [$levels[0]]);

        foreach (array_slice($levels, 1) as $level) {
            $ranked->unionAll($values->newQuery()->selectRaw('?', [$level]));
        }

        return $values->crossJoinSub($ranked, 'access_levels')->select('access_levels.operand')->where(function (Builder $bounds) use ($levels): void {
            foreach ($levels as $rank => $level) {
                $bounds->orWhere(fn (Builder $bound): Builder => $bound->where('access_levels.operand', $level)
                    ->whereIn('access_anchor.value_text', array_slice($levels, $rank)));
            }
        });
    }

    /** The byte range covers the exact path and all slash descendants. Final SQL proves the actual prefix. */
    private function prefixRange(Builder $records, ResourceTypeData $resource, ?string $boundary, int|string|null $after, Builder $values, string $column, string $driver): Builder
    {
        $actual = ResourcePredicateService::RECORDS.'.'.$column;
        $operand = ResourcePredicateService::exactText($records, 'access_anchor.value_text', $driver);
        $isMysqlFamily = in_array($driver, ['mysql', 'mariadb'], true);
        $successor = $isMysqlFamily ? "concat({$operand}, '0')" : "{$operand} || '0'";
        $bounds = $values->distinct(false);
        $lower = (clone $bounds)->select(new RegisteredSqlExpression("min({$operand})"));
        $upper = $bounds->select(new RegisteredSqlExpression("max({$successor})"));
        $filters = $records->newQuery();

        if ($isMysqlFamily) {
            // Collate the scalar bounds so the resource column remains indexable.
            $qualified = $records->getGrammar()->wrap($actual);
            $collation = ResourcePredicateService::exactCollation($driver);
            $filters->whereRaw(new RegisteredSqlExpression("{$qualified} >= (({$lower->toSql()}) COLLATE {$collation})"), $lower->getBindings())
                ->whereRaw(new RegisteredSqlExpression("{$qualified} < (({$upper->toSql()}) COLLATE {$collation})"), $upper->getBindings());

        } else {
            $qualified = new RegisteredSqlExpression(ResourcePredicateService::exactText($records, $actual, $driver));
            $filters->where($qualified, '>=', $lower)->where($qualified, '<', $upper);
        }

        if (in_array($driver, ['mariadb', 'pgsql'], true)) {
            // Materialize the covering range before ORDER BY encourages a primary-key scan.
            $candidate = ResourcePredicateService::RECORDS;
            $key = "{$candidate}.{$resource->recordColumn}";
            $table = "{$resource->table} as {$candidate}";
            $range = $filters->from($table)->select("{$key} as record_key")->distinct();

            if ($resource->organisationColumn !== null) {
                $range->where("{$candidate}.{$resource->organisationColumn}", $boundary);
            }

            if ($after !== null) {
                $range->where($key, '>', $after);
            }

            if ($driver === 'pgsql') {
                return $this->proveLookup($records, $range->orderBy('record_key'), $key)->orderBy('access_lookup.record_key');
            }

            $this->excludeDisjointPrefixRange($range, $resource, $boundary, $actual, $lower, $upper);

            return $records->fromSub($range, 'access_path_range')->join($table, $key, '=', 'access_path_range.record_key');
        }

        $this->prependFilters($records, $filters);

        return $records;
    }

    /** Index endpoints let MariaDB skip its covering index scan for a disjoint prefix range. */
    private function excludeDisjointPrefixRange(Builder $range, ResourceTypeData $resource, ?string $boundary, string $actual, Builder $lower, Builder $upper): void
    {
        $candidate = ResourcePredicateService::RECORDS;
        $endpoints = $range->newQuery()->from("{$resource->table} as {$candidate}")->whereNotNull($actual);

        if ($resource->organisationColumn !== null) {
            $endpoints->where("{$candidate}.{$resource->organisationColumn}", $boundary);
        }

        $columnSql = $range->getGrammar()->wrap($actual);
        $collation = ResourcePredicateService::exactCollation('mariadb');
        $first = (clone $endpoints)->select($actual)->orderBy($actual)->limit(1);
        $last = $endpoints->select($actual)->orderByDesc($actual)->limit(1);
        $native = (clone $first)->select(new RegisteredSqlExpression("collation({$columnSql})"));
        $gate = $range->newQuery()->whereRaw(new RegisteredSqlExpression(
            "(({$native->toSql()}) <> ? or ((({$last->toSql()}) collate {$collation}) >= ({$lower->toSql()}) and (({$first->toSql()}) collate {$collation}) < ({$upper->toSql()})))",
        ), [...$native->getBindings(), $collation, ...$last->getBindings(), ...$lower->getBindings(), ...$first->getBindings(), ...$upper->getBindings()]);
        $this->prependFilters($range, $gate);
    }

    /** Put cheap candidate filters ahead of the complete perimeter on engines that use predicate order. */
    private function prependFilters(Builder $records, Builder $filters): void
    {
        $records->wheres = [...$filters->wheres, ...$records->wheres];
        $records->setBindings([...$filters->getRawBindings()['where'], ...$records->getRawBindings()['where']], 'where');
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
        // An empty operand relation cannot yield a row, even on a planner that starts with the candidate table.
        $this->prependFilters($records, $records->newQuery()->whereExists($values));

        if ($relation === null) {
            return $records->whereColumn("{$candidate}.{$column}", 'access_page_values.operand')->distinct();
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
    private function build(
        PerimeterRequestData $request,
        ?Builder $candidate = null,
        ?Closure $observeActorGrants = null,
        ?string $candidateTable = null,
        bool $hasUnrestrictedFastPath = false,
        bool $isParentJoined = false,
    ): Builder {
        $database = $this->database->connection();
        $resource = $this->registry->find($request->resourceType);
        $recordAlias = ResourcePredicateService::RECORDS;

        if ($resource === null) {
            return $database->table('resource_grants as '.$recordAlias)->whereRaw('1 = 0')->select("{$recordAlias}.id as record_key");
        }

        $records = $candidate === null
            ? $database->table(($candidateTable ?? $resource->table).' as '.$recordAlias)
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

        return $this->authorize($records, $request, $resource, $database, $observeActorGrants, $hasUnrestrictedFastPath, $isParentJoined);
    }

    /** @param (Closure(Builder): void)|null $observeActorGrants */
    private function authorize(
        Builder $records,
        PerimeterRequestData $request,
        ResourceTypeData $resource,
        Connection $database,
        ?Closure $observeActorGrants,
        bool $hasUnrestrictedFastPath,
        bool $isParentJoined,
    ): Builder {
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
            $this->epochs->assertCurrent($database,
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
        $this->lane($records, $request, $resource, $instant, $actor, $subject['id'], $subject['user'], $hasUnrestrictedFastPath, $observeActorGrants);

        if ($requiresOwner && $root['id'] !== $subject['id']) {
            $human = new PerimeterActorData($root['id'], $actor->organisationId, $actor->guard, audiences: $actor->ownerAudiences);
            $this->lane($records, $request, $resource, $instant, $human, $root['id'], $root['user'], $hasUnrestrictedFastPath);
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

            if (! $isParentJoined) {
                $records->whereIn("access_candidate.{$resource->recordColumn}", $this->parentRecords($request, $parent));
            }
        }

        return $records;
    }

    private function parentRecords(PerimeterRequestData $request, ResourceTypeData $parent): Builder
    {
        $parentRequest = new PerimeterRequestData($parent->name, $request->action, $request->organisationId, $request->scope);

        return $this->build($parentRequest)->select("access_candidate.{$parent->recordColumn} as parent_key");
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
    private function lane(
        Builder $records,
        PerimeterRequestData $request,
        ResourceTypeData $resource,
        string $instant,
        PerimeterActorData $actor,
        string $principalId,
        int|string|null $userId,
        bool $hasUnrestrictedFastPath,
        ?Closure $observeGrants = null,
    ): void {
        $grants = $this->eligible($records, $request, $resource, $instant, ResourcePredicateService::GRANTS);
        $this->subjects->apply($grants, $actor, $principalId, $userId, $instant, ResourcePredicateService::GRANTS);
        $this->subjects->provenance($grants, $principalId, $request->organisationId, ResourcePredicateService::GRANTS);

        $observeGrants?->__invoke((clone $grants)->select(['access_grant.id', 'access_grant.effect'])->distinct());
        // Older readers fail closed on eligible effects added by newer code.
        $records->whereNotExists((clone $grants)->where('access_grant.effect', '<>', GrantEffectEnum::Allow->value));

        // Select applicable subject witnesses before evaluating candidate
        // terms. Identical whole predicates shared by several roles or groups
        // need only one representative, without a PHP grant list or axis union.
        $grants->where('access_grant.effect', GrantEffectEnum::Allow->value);
        $representatives = $this->memo?->representatives($grants) ?? PerimeterMemoService::groupRepresentatives($grants);
        $allowed = $records->getConnection()->table('resource_grants as access_grant')->selectRaw('1')
            ->joinSub($representatives, 'access_live_grants', 'access_live_grants.grant_id', '=', 'access_grant.id');
        $this->predicates->grantScope($allowed, $resource);
        // Keep the EXISTS shape for keyset paging. PostgreSQL can plan the
        // correlated CASE branches before limiting the indexed record scan.
        $this->predicates->terms($allowed, $resource, hasUnrestrictedFastPath: $hasUnrestrictedFastPath);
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
        $records->whereNotExists((clone $profile)->where('access_grant.effect', '<>', GrantEffectEnum::Allow->value));
        $this->predicates->grantScope($profile, $resource);
        $hasRoleBinding = $database->table('resource_grant_terms')->useWritePdo()->where('constraint_name', 'access.role-binding')
            ->whereIn('grant_id', $database->table('resource_grants')->select('id')->where('principal_id', $ceiling)
                ->where('resource_type', $resource->name)->whereNull('revoked_at'))->exists();

        if ($hasRoleBinding) {
            $this->selectedRole($profile, $actor, $request, $resource, $instant, $ceiling);
        }

        $this->predicates->terms($profile, $resource, hasVerifiedRoleBinding: $hasRoleBinding);

        $records->where(function (Builder $ceilings) use ($profile, $owner, $actor, $ceiling, $instant, $request): void {
            $ceilings->whereExists($profile->where('access_grant.effect', GrantEffectEnum::Allow->value));

            if ($owner !== null) {
                $sameBoundary = $ceilings->getConnection()->table('resource_grants as owner_ceiling')->selectRaw('1')
                    ->where('organisation_id', $actor->organisationId)->where('principal_id', $ceiling)
                    ->where('resource_type', ResourceRegistryService::OWNER_EQUIVALENT)->where('action_kind', 'single')
                    ->where('action_key', ResourceRegistryService::FOLLOW_OWNER)->where('action_version', 1)
                    ->where('scope_kind', 'boundary')->where('schema_version', 1)->whereNull('revoked_at')
                    ->where('subject_kind', 'principal');
                $this->window($sameBoundary, 'owner_ceiling', $instant);
                $this->subjects->provenance($sameBoundary, $ceiling, $request->organisationId, 'owner_ceiling');
                $ceilings->orWhereExists($sameBoundary->where('effect', GrantEffectEnum::Allow->value));
            }
        });

        $unsupported = $database->table('resource_grants as access_reserved_ceiling')->selectRaw('1')
            ->where('organisation_id', $actor->organisationId)->where('principal_id', $ceiling)
            ->where('resource_type', ResourceRegistryService::OWNER_EQUIVALENT)
            ->where('effect', '<>', GrantEffectEnum::Allow->value)->whereNull('revoked_at');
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
        // The bound term is joined, not nested in its own EXISTS: SQLite
        // before 3.46 has a fixed parser stack.
        $roleGrants->whereExists($this->subjects->role($roleGrants, $actor, 'access_selected')
            ->join('resource_grant_terms as access_bound_role', 'access_bound_role.value_uuid', '=', 'access_roles.public_id')
            ->whereColumn('access_bound_role.grant_id', 'access_grant.id')
            ->where('access_bound_role.constraint_name', 'access.role-binding')->where('access_bound_role.constraint_version', 1)
            ->where('access_bound_role.operator', 'equals')->where('access_bound_role.operand_type', 'uuid'));
        $this->subjects->provenance($roleGrants, $ceiling, $actor->organisationId, 'access_selected');
        $denied = (clone $roleGrants)->where('access_selected.effect', '<>', GrantEffectEnum::Allow->value);
        $this->predicates->grantScope($roleGrants, $resource, 'access_selected');
        $this->predicates->terms($roleGrants, $resource, alias: 'access_selected');
        // Flat: AND binds tighter than OR, and this group encloses the OR.
        $profile->where(function (Builder $role) use ($binding, $roleGrants, $denied): void {
            $role->whereNotExists($binding)->orWhereNotExists($denied)
                ->whereExists($roleGrants->where('access_selected.effect', GrantEffectEnum::Allow->value));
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
