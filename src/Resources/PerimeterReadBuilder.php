<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Database\Query\Builder;

/** Preserves Laravel's base query reads while refusing writes through a perimeter.
 *
 * @internal
 */
final class PerimeterReadBuilder extends Builder
{
    private const string WRITE_ERROR = 'Use the resource write action to check current and proposed attributes.';

    /** Preserve SQL shape, bindings and callbacks when exposing an authorized Eloquent query. */
    public static function fromAuthorizedQuery(Builder $query): self
    {
        $read = new self($query->getConnection(), $query->getGrammar(), $query->getProcessor());

        foreach (array_intersect_key(get_object_vars($query), get_object_vars($read)) as $property => $value) {
            $read->{$property} = $value;
        }

        return $read;
    }

    /** @param array<array-key, mixed> $values */
    public function insert(array $values): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    /** @param array<array-key, mixed> $values */
    public function insertOrIgnore(array $values): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    /**
     * @param  array<array-key, mixed>  $values
     * @param  list<string>  $returning
     * @param  string|list<string>|null  $uniqueBy
     */
    public function insertOrIgnoreReturning(array $values, array $returning = ['*'], array|string|null $uniqueBy = null): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    /** @param array<array-key, mixed> $values */
    public function insertGetId(array $values, $sequence = null): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    /** @param list<string> $columns */
    public function insertUsing(array $columns, $query): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    /** @param list<string> $columns */
    public function insertOrIgnoreUsing(array $columns, $query): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    /** @param array<string, mixed> $values */
    public function update(array $values): never
    {
        // Laravel's increment and decrement variants also call update().
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    /** @param array<string, mixed> $values */
    public function updateFrom(array $values): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    /**
     * @param  array<string, mixed>  $attributes
     * @param  array<string, mixed>|callable  $values
     */
    public function updateOrInsert(array $attributes, array|callable $values = []): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    /**
     * @param  array<array-key, mixed>  $values
     * @param  string|list<string>  $uniqueBy
     * @param  array<array-key, mixed>|null  $update
     */
    public function upsert(array $values, array|string $uniqueBy, ?array $update = null): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    public function delete($id = null): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }

    public function truncate(): never
    {
        throw new PerimeterMissingException(self::WRITE_ERROR);
    }
}
