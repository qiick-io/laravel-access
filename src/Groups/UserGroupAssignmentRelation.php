<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Support\Collection;

/**
 * Group membership and role relationships stay readable. Their pivot
 * mutators share the exact group and transaction checked by the write action.
 * The relation owns the check because Laravel may use a bulk pivot query.
 *
 * @template TRelated of Model
 * @template TGroup of UserGroup
 *
 * @extends BelongsToMany<TRelated, TGroup>
 *
 * @internal
 */
final class UserGroupAssignmentRelation extends BelongsToMany
{
    /** @param array<array-key, mixed> $attributes */
    public function attach($ids, array $attributes = [], $touch = true): void
    {
        $this->getParent()->assertResourceWriteIsHeld();
        parent::attach($ids, $attributes, $touch);
    }

    public function detach($ids = null, $touch = true): int
    {
        $this->getParent()->assertResourceWriteIsHeld();

        return parent::detach($ids, $touch);
    }

    /**
     * @param  Collection<array-key, mixed>|Model|array<array-key, mixed>|int|string  $ids
     * @return array{attached: array<array-key, mixed>, detached: array<array-key, mixed>, updated: array<array-key, mixed>}
     */
    public function sync($ids, $detaching = true): array
    {
        $this->getParent()->assertResourceWriteIsHeld();

        return parent::sync($ids, $detaching);
    }

    /** @param array<array-key, mixed> $attributes */
    public function updateExistingPivot($id, array $attributes, $touch = true): int
    {
        $this->getParent()->assertResourceWriteIsHeld();

        return parent::updateExistingPivot($id, $attributes, $touch);
    }
}
