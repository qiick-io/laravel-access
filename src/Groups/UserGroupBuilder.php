<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Str;

/**
 * Protects lifecycle and boundary writes that Eloquent can issue without model events.
 * A model save has the locked group as its builder model. A bulk operation
 * has no such owner and cannot stand in for the guarded group action.
 *
 * @template TGroup of UserGroup
 *
 * @extends Builder<TGroup>
 *
 * @internal
 */
final class UserGroupBuilder extends Builder
{
    /** @param TGroup $group */
    public function __construct(QueryBuilder $query, UserGroup $group)
    {
        parent::__construct($query);
        $this->setModel($group);
    }

    /** @param array<string, mixed> $values */
    public function update(array $values): int
    {
        $this->assertColumnWritesAreHeld(array_keys($values));

        return parent::update($values);
    }

    /**
     * Laravel updates every supplied column on conflict when no list is
     * given. A specified list can exclude boundary columns used on insert.
     *
     * @param  array<array-key, array<string, mixed>|bool|float|int|object|string|null>  $values
     * @param  array<int, string>|string  $uniqueBy
     * @param  array<array-key, mixed>|null  $update
     */
    public function upsert(array $values, $uniqueBy, $update = null): int
    {
        if ($values === []) {
            return 0;
        }

        $firstValue = reset($values);
        $updatedColumns = $update === null
            ? array_keys(is_array($firstValue) ? $firstValue : $values)
            : array_map(static fn (int|string $key, mixed $value): mixed => is_numeric($key) ? $value : $key, array_keys($update), $update);
        $this->assertColumnWritesAreHeld($updatedColumns);

        return parent::upsert($values, $uniqueBy, $update);
    }

    /** @param array<string, mixed> $extra */
    public function increment($column, $amount = 1, array $extra = []): int
    {
        $this->assertColumnWritesAreHeld([$column, ...array_keys($extra)]);

        return parent::increment($column, $amount, $extra);
    }

    /** @param array<string, mixed> $extra */
    public function decrement($column, $amount = 1, array $extra = []): int
    {
        $this->assertColumnWritesAreHeld([$column, ...array_keys($extra)]);

        return parent::decrement($column, $amount, $extra);
    }

    /**
     * The query builder also provides these batch operations on Laravel 12.0.
     * Add the Eloquent timestamp explicitly so both supported versions agree.
     *
     * @param  array<string, float|int|numeric-string>  $columns
     * @param  array<string, mixed>  $extra
     */
    public function incrementEach(array $columns, array $extra = []): int
    {
        $this->assertColumnWritesAreHeld([...array_keys($columns), ...array_keys($extra)]);

        return $this->toBase()->incrementEach($columns, $this->timestampedCounterAttributes($extra));
    }

    /**
     * @param  array<string, float|int|numeric-string>  $columns
     * @param  array<string, mixed>  $extra
     */
    public function decrementEach(array $columns, array $extra = []): int
    {
        $this->assertColumnWritesAreHeld([...array_keys($columns), ...array_keys($extra)]);

        return $this->toBase()->decrementEach($columns, $this->timestampedCounterAttributes($extra));
    }

    /**
     * Query builder assignments use column names as keys.
     *
     * @param  array<string, mixed>  $extra
     * @return array<string, mixed>
     */
    private function timestampedCounterAttributes(array $extra): array
    {
        return array_filter($this->addUpdatedAtColumn($extra), is_string(...), ARRAY_FILTER_USE_KEY);
    }

    /** @param array<array-key, mixed> $columns */
    private function assertColumnWritesAreHeld(array $columns): void
    {
        $group = $this->getModel();
        $deletedAtColumn = $group->getDeletedAtColumn();

        foreach ($columns as $column) {
            if (! is_string($column)) {
                continue;
            }

            $attribute = Str::afterLast($column, '.');

            if (strcasecmp($attribute, $deletedAtColumn) === 0 || strcasecmp($attribute, 'organisation_id') === 0 || strcasecmp($attribute, 'is_instance') === 0) {
                $group->assertResourceWriteIsHeld();
            }
        }
    }

    public function forceDelete(): mixed
    {
        $this->getModel()->assertResourceWriteIsHeld();

        return parent::forceDelete();
    }
}
