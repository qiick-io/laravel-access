<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Database\Eloquent\ModelNotFoundException;
use Qiick\Access\Data\PerimeterRequestData;

/** Protects registered Eloquent resources, including model restoration and reload.
 *
 * @api
 */
trait GuardsResourcePerimeterTrait
{
    private ?PerimeterRequestData $accessPerimeterRequest = null;

    /** @return PerimeterBuilder<$this> */
    public function newEloquentBuilder($query): PerimeterBuilder
    {
        return new PerimeterBuilder($query, $this);
    }

    /** @internal Reused only for fresh reads against the current actor. */
    public function rememberPerimeter(PerimeterRequestData $request): void
    {
        $this->accessPerimeterRequest = $request;
    }

    public function newQueryForRestoration($ids): never
    {
        throw new PerimeterMissingException('Queued resource jobs must reauthorize public IDs.');
    }

    /**
     * @param array<int|string, array<mixed>|(\Closure(\Illuminate\Database\Eloquent\Relations\Relation<*, *, *>): mixed)|string>|string $with
     * @return static|null
     */
    public function fresh($with = [])
    {
        if (! $this->exists) {
            return null;
        }

        return $this->perimeterReload()->with(is_string($with) ? array_filter(func_get_args(), is_string(...)) : $with)->first();
    }

    public function refresh(): static
    {
        return $this->reloadAuthorized(false);
    }

    public function refreshForUpdate(): static
    {
        return $this->reloadAuthorized(true);
    }

    /** @return PerimeterBuilder<static> */
    private function perimeterReload(): PerimeterBuilder
    {
        $request = $this->accessPerimeterRequest ?? throw new PerimeterMissingException('A resource reload needs a perimeter.');
        $builder = $this->newQuery();

        if (! $builder instanceof PerimeterBuilder) {
            throw new PerimeterMissingException('A resource reload needs a protected builder.');
        }

        return $builder->forPerimeter($request)->whereKey($this->getKey());
    }

    /** @return $this */
    private function reloadAuthorized(bool $isLocked): static
    {
        if (! $this->exists) {
            return $this;
        }

        $builder = $this->perimeterReload();

        if ($isLocked) {
            $builder->lockForUpdate();
        }

        $fresh = $builder->first();
        $this->setRelations([]);

        if ($fresh === null) {
            $this->setRawAttributes([], true);

            throw (new ModelNotFoundException)->setModel(static::class);
        }

        $this->setRawAttributes($fresh->getAttributes(), true);

        return $this;
    }
}
