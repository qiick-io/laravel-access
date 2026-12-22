<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Relations\Pivot;
use LogicException;
use Qiick\Access\Laravel\StoresUtcDatesTrait;

/** Enforces the relation's write context when a pivot is persisted directly.
 *
 * @internal
 */
final class UserGroupAssignmentPivot extends Pivot
{
    use InvalidatesPermissionFactsTrait;
    use StoresUtcDatesTrait;

    /** Keep the public pivot attributes as database strings while normalizing writes. */
    public function setAttribute($key, $value)
    {
        return parent::setAttribute($key, in_array($key, ['starts_at', 'expires_at'], true) ? $this->fromDateTime($value) : $value);
    }

    /** @param array{touch?: bool|null} $options */
    public function save(array $options = []): bool
    {
        UserGroupAssignmentRelation::assertAssignmentWriteIsHeld($this->pivotParent);

        if (GroupRoleBoundaryService::appliesTo($this->getTable())) {
            return $this->getConnection()->transaction(function () use ($options): bool {
                $this->assertRoleAssignmentIsAllowed();

                return parent::save($options);
            });
        }

        return parent::save($options);
    }

    /** A hydrated role pivot stays attached to the group that owns the write. */
    private function assertRoleAssignmentIsAllowed(): void
    {
        $group = $this->pivotParent;
        $role = $this->pivotRelated;

        if (! $group instanceof UserGroup || $role === null) {
            throw new LogicException('A group role pivot needs its group and role models.');
        }

        $pivotGroupKey = filter_var($this->getAttribute('user_group_id'), FILTER_VALIDATE_INT);

        if ($pivotGroupKey === false || $pivotGroupKey !== filter_var($group->getKey(), FILTER_VALIDATE_INT)
            || ($this->exists && $this->isDirty(['user_group_id', 'role_id']))) {
            throw new LogicException('Group role pivot keys must match the group and cannot be changed.');
        }

        GroupRoleBoundaryService::assertAssignable($group, $role, [$this->getAttribute('role_id')]);
    }

    /**
     * Role pivots have only assignment keys and timestamps. Laravel 12
     * proxies batch counters to the builder, so check before dispatch.
     *
     * @param  array<array-key, mixed>  $parameters
     */
    public function __call($method, $parameters): mixed
    {
        if (GroupRoleBoundaryService::appliesTo($this->getTable()) && in_array($method, [
            'increment', 'decrement', 'incrementQuietly', 'decrementQuietly',
            'incrementEach', 'decrementEach', 'incrementEachQuietly', 'decrementEachQuietly',
        ], true)) {
            throw new LogicException('Group role pivots do not support counter updates.');
        }

        return parent::__call($method, $parameters);
    }

    public function delete(): int
    {
        UserGroupAssignmentRelation::assertAssignmentWriteIsHeld($this->pivotParent);

        return parent::delete();
    }
}
