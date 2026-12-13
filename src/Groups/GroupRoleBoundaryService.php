<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use LogicException;

/**
 * Keeps group-role reads and pivot validation on the same SQL boundary.
 *
 * @internal
 */
final class GroupRoleBoundaryService
{
    public static function restrict(Builder $query, string $roleOrganisationColumn): void
    {
        $query->where(static function (Builder $boundary) use ($roleOrganisationColumn): void {
            $boundary->whereNull($roleOrganisationColumn)
                ->orWhereColumn($roleOrganisationColumn, 'user_groups.organisation_id');
        });
    }

    public static function appliesTo(string $pivotTable): bool
    {
        return $pivotTable === 'user_group_role' && config('permission.teams') === true;
    }

    /**
     * Validate the persisted boundary even when the relation's group model
     * has stale or unsaved attributes.
     *
     * @param  list<mixed>  $roleIds
     *
     * @throws LogicException when a role or group is missing or out of scope
     */
    public static function assertAssignable(Model $group, Model $role, array $roleIds): void
    {
        $roleKeys = [];

        foreach ($roleIds as $roleId) {
            if (! is_int($roleId) && ! is_string($roleId)) {
                throw new LogicException('A group role assignment needs a persisted role.');
            }

            $roleKeys[] = $roleId;
        }

        $query = $group->getConnection()->table($role->getTable())
            ->crossJoin('user_groups')
            ->where('user_groups.id', $group->getKey())
            ->whereIn($role->getQualifiedKeyName(), $roleKeys);
        self::restrict($query, $role->qualifyColumn(config()->string('permission.column_names.team_foreign_key', 'team_id')));

        // Keep the validated role definitions and group stable until the pivot
        // write commits. PostgreSQL cannot lock an aggregate result.
        $assignableRoles = $query->lockForUpdate()->pluck($role->getQualifiedKeyName())->all();

        if (count($assignableRoles) !== count(array_unique($roleKeys))) {
            throw new LogicException('A group can only be assigned global roles or roles from its own organisation.');
        }
    }
}
