<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Str;

/**
 * Protects lifecycle writes that Eloquent can issue without model events.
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
        $group = $this->getModel();
        $deletedAtColumn = strtolower($group->getDeletedAtColumn());

        foreach (array_keys($values) as $column) {
            if (Str::afterLast(strtolower($column), '.') === $deletedAtColumn) {
                $group->assertResourceWriteIsHeld();
            }
        }

        return parent::update($values);
    }

    public function forceDelete(): mixed
    {
        $this->getModel()->assertResourceWriteIsHeld();

        return parent::forceDelete();
    }
}
