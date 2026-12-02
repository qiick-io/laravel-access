<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Closure;
use Illuminate\Contracts\Database\Query\Expression;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Data\ResourceTypeData;

/** A required execution guard that persists even when ordinary model scopes are removed.
 *
 * @template ModelType of Model
 *
 * @extends Builder<ModelType>
 *
 * @api
 */
final class PerimeterBuilder extends Builder
{
    private ?PerimeterRequestData $perimeterRequest = null;

    /** @var array<array-key, mixed>|null */
    private ?array $authorizedWheres = null;

    /** @param ModelType $model */
    public function __construct(QueryBuilder $query, Model $model)
    {
        parent::__construct($query);
        $this->setModel($model);
    }

    public function forPerimeter(PerimeterRequestData $request): static
    {
        $this->perimeterRequest = $request;
        $this->authorizedWheres = null;

        return $this;
    }

    public function applyScopes(): static
    {
        $request = $this->perimeterRequest ?? throw new PerimeterMissingException('A registered resource query needs a perimeter.');
        $scoped = clone parent::applyScopes();
        $resource = $scoped->assertQueryShape($request);
        $query = $scoped->query;

        $authorized = app(PerimeterEvaluatorService::class)->constraintFor($request)->query()->selectRaw('1')
            ->whereColumn('access_authorized.record_key', $resource->table.'.'.$resource->recordColumn);

        if ($resource->organisationColumn !== null) {
            $authorized->whereColumn('access_authorized.boundary_key', $resource->table.'.'.$resource->organisationColumn);
        }

        if ($resource->fieldColumn !== null) {
            $authorized->whereColumn('access_authorized.field_key', $resource->table.'.'.$resource->fieldColumn);
        }

        // callScope groups caller OR clauses before adding the mandatory AND.
        $scoped->callScope(static fn () => $query->whereExists($authorized)->useWritePdo());
        $scoped->authorizedWheres = $query->wheres;

        return $scoped;
    }

    public function getModels($columns = ['*']): array
    {
        $request = $this->perimeterRequest;

        if ($request === null) {
            throw new PerimeterMissingException('A registered resource model cannot hydrate without a perimeter.');
        }

        if ($this->authorizedWheres !== $this->query->wheres) {
            return $this->applyScopes()->getModels($columns);
        }

        $this->assertQueryShape($request, (array) $columns);
        $models = parent::getModels($columns);

        foreach ($models as $model) {
            if (method_exists($model, 'rememberPerimeter')) {
                $model->rememberPerimeter($request);
            }
        }

        return $models;
    }

    /** Refuse raw access to the pending model query. */
    public function getQuery(): never
    {
        throw new PerimeterMissingException('Use the registered perimeter relation or execute the protected model query.');
    }

    public function toBase(): QueryBuilder
    {
        return PerimeterReadBuilder::fromAuthorizedQuery($this->applyScopes()->query);
    }

    /** @param  array<array-key, mixed>  $columns */
    private function assertQueryShape(PerimeterRequestData $request, array $columns = []): ResourceTypeData
    {
        $resource = app(ResourceRegistryService::class)->find($request->resourceType);

        if ($resource === null || $resource->model !== $this->getModel()::class || $this->getModel()->getTable() !== $resource->table) {
            throw new PerimeterMissingException('The perimeter does not apply to this resource model.');
        }

        if ($this->query->from !== $resource->table || $this->query->joins !== null || $this->query->unions !== null) {
            throw new PerimeterMissingException('Compose joined resources from separately authorized perimeter relations.');
        }

        if (array_any($this->query->columns ?? $columns, static fn (mixed $column): bool => ! is_string($column))) {
            throw new PerimeterMissingException('Compose subquery projections from separately authorized perimeter relations.');
        }

        return $resource;
    }

    /**
     * Laravel groups disjunctions inside scopes using its raw query.
     * Keep that work internal because the public query accessor is guarded.
     *
     * @param  array<array-key, mixed>  $parameters
     */
    protected function callScope(callable $scope, array $parameters = []): mixed
    {
        $originalWhereCount = count($this->query->wheres);
        $result = $scope($this, ...$parameters) ?? $this;

        if (count($this->query->wheres) > $originalWhereCount) {
            $this->addNewWheresWithinGroup($this->query, $originalWhereCount);
        }

        return $result;
    }

    /**
     * @param  array<array-key, mixed>  $whereSlice
     * @return array{type: 'Nested', query: QueryBuilder, boolean: string}
     */
    protected function createNestedWhere($whereSlice, $boolean = 'and'): array
    {
        $group = $this->query->forNestedWhere();
        $group->wheres = $whereSlice;

        return ['type' => 'Nested', 'query' => $group, 'boolean' => $boolean];
    }

    /** @param  (Closure(static|QueryBuilder): mixed)|string|array<array-key, mixed>|Expression  $column */
    public function where($column, $operator = null, $value = null, $boolean = 'and'): static
    {
        if ($column instanceof Closure && $operator === null) {
            $nested = new self($this->query->forNestedWhere(), $this->getModel());
            $nested->scopes = $this->scopes;
            $column($nested);
            $this->eagerLoad = [...$this->eagerLoad, ...$nested->eagerLoad];
            $this->withoutGlobalScopes($nested->removedScopes());
            $this->query->addNestedWhereQuery($nested->query, $boolean);

            return $this;
        }

        return parent::where($column, ...array_slice(func_get_args(), 1));
    }

    /** @param array<string, mixed> $values */
    public function update(array $values): never
    {
        throw new PerimeterMissingException('Use the resource write action to check current and proposed attributes.');
    }

    public function delete(): never
    {
        throw new PerimeterMissingException('Use the resource write action to check the delete perimeter.');
    }

    public function forceDelete(): never
    {
        throw new PerimeterMissingException('Use the resource write action to check the delete perimeter.');
    }

    /**
     * @param  array<array-key, mixed>  $values
     * @param  string|array<array-key, string>  $uniqueBy
     * @param  array<array-key, mixed>|null  $update
     */
    public function upsert(array $values, $uniqueBy, $update = null): never
    {
        throw new PerimeterMissingException('A bulk upsert cannot authorize proposed resource attributes.');
    }

    /**
     * Keep Laravel's signature. The rejected operation never consumes its amount.
     *
     * @param  array<string, mixed>  $extra
     */
    public function increment($column, $amount = 1, array $extra = []): never // @pest-mutate-ignore:DecrementInteger,IncrementInteger
    {
        throw new PerimeterMissingException('Use the resource write action to check proposed attributes.');
    }

    /**
     * Keep Laravel's signature. The rejected operation never consumes its amount.
     *
     * @param  array<string, mixed>  $extra
     */
    public function decrement($column, $amount = 1, array $extra = []): never // @pest-mutate-ignore:DecrementInteger,IncrementInteger
    {
        throw new PerimeterMissingException('Use the resource write action to check proposed attributes.');
    }

    /** @param array<string, int|float> $columns
     * @param  array<string, mixed>  $extra
     */
    public function incrementEach(array $columns, array $extra = []): never
    {
        throw new PerimeterMissingException('Use the resource write action to check proposed attributes.');
    }

    /** @param array<string, int|float> $columns
     * @param  array<string, mixed>  $extra
     */
    public function decrementEach(array $columns, array $extra = []): never
    {
        throw new PerimeterMissingException('Use the resource write action to check proposed attributes.');
    }

    /** @param string|list<string>|null $column */
    public function touch($column = null): never
    {
        throw new PerimeterMissingException('Use the resource write action to check proposed attributes.');
    }

    /** @param array<array-key, mixed> $bindings */
    public function fromQuery($query, $bindings = []): never
    {
        throw new PerimeterMissingException('Use the registered perimeter relation to hydrate resource models.');
    }

    /** @param array<array-key, mixed> $parameters */
    public function __call($method, $parameters)
    {
        if (in_array(strtolower($method), ['insert', 'insertgetid', 'insertorignore', 'insertorignorereturning', 'insertusing',
            'insertorignoreusing', 'truncate', 'updatefrom', 'updateorinsert'], true)) {
            throw new PerimeterMissingException('Use the resource write action to check proposed attributes.');
        }

        return parent::__call($method, $parameters);
    }
}
