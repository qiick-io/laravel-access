<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Relations\Pivot;

/** Enforces the relation's write context when a pivot is persisted directly.
 *
 * @internal
 */
final class UserGroupAssignmentPivot extends Pivot
{
    /** @param array{touch?: bool|null} $options */
    public function save(array $options = []): bool
    {
        UserGroupAssignmentRelation::assertAssignmentWriteIsHeld($this->pivotParent);

        return parent::save($options);
    }

    public function delete(): int
    {
        UserGroupAssignmentRelation::assertAssignmentWriteIsHeld($this->pivotParent);

        return parent::delete();
    }
}
