<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Qiick\Access\Data\PerimeterRequestData;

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

    private bool $hasAppliedPerimeter;

    /** @param ModelType $model */
    public function __construct(QueryBuilder $query, Model $model)
    {
        parent::__construct($query);
        $this->setModel($model);
        $this->hasAppliedPerimeter = false;
    }

    public function forPerimeter(PerimeterRequestData $request): static
    {
        $this->perimeterRequest = $request;

        return $this;
    }

    public function applyScopes(): static
    {
        $request = $this->perimeterRequest ?? throw new PerimeterMissingException('A registered resource query needs a perimeter.');
        $resource = app(ResourceRegistryService::class)->find($request->resourceType);

        if ($resource === null || $resource->model !== $this->getModel()::class || $this->getModel()->getTable() !== $resource->table) {
            throw new PerimeterMissingException('The perimeter does not apply to this resource model.');
        }

        $scoped = clone parent::applyScopes();
        $query = $scoped->getQuery();

        if ($query->from !== $resource->table || $query->joins !== null || $query->unions !== null) {
            throw new PerimeterMissingException('Compose joined resources from separately authorized perimeter relations.');
        }

        $authorized = app(PerimeterEvaluatorService::class)->constraintFor($request)->query()->selectRaw('1')
            ->whereColumn('access_authorized.record_key', $resource->table.'.'.$resource->recordColumn);

        if ($resource->organisationColumn !== null) {
            $authorized->whereColumn('access_authorized.boundary_key', $resource->table.'.'.$resource->organisationColumn);
        }

        if ($resource->fieldColumn !== null) {
            $authorized->whereColumn('access_authorized.field_key', $resource->table.'.'.$resource->fieldColumn);
        }

        // callScope groups caller OR clauses before adding the mandatory AND.
        $scoped->callScope(static function (Builder $builder) use ($authorized): void {
            $builder->getQuery()->whereExists($authorized)->useWritePdo();
        });
        $scoped->hasAppliedPerimeter = true;

        return $scoped;
    }

    public function getModels($columns = ['*']): array
    {
        $request = $this->perimeterRequest;

        if ($request === null) {
            throw new PerimeterMissingException('A registered resource model cannot hydrate without a perimeter.');
        }

        if (! $this->hasAppliedPerimeter) {
            return $this->applyScopes()->getModels($columns);
        }

        $models = parent::getModels($columns);

        foreach ($models as $model) {
            if (method_exists($model, 'rememberPerimeter')) {
                $model->rememberPerimeter($request);
            }
        }

        return $models;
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
