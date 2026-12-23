<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\Query\Grammars\MySqlGrammar;
use Illuminate\Database\Query\Grammars\PostgresGrammar;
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
            $boundary->whereNull($roleOrganisationColumn);
            self::orWhereText($boundary, self::organisationText($boundary, $roleOrganisationColumn).' = '.self::organisationText($boundary, 'user_groups.organisation_id'));
        });
    }

    /**
     * Adds the rows of exactly this organisation. The caller has already
     * narrowed the query by user or role id, so the comparison needs no index.
     */
    public static function orWhereOrganisation(Builder $query, string $column, string|int $organisationId): void
    {
        $value = $query->getGrammar() instanceof PostgresGrammar ? strtolower((string) $organisationId) : (string) $organisationId;

        self::orWhereText($query, self::organisationText($query, $column).' = ?', [$value]);
    }

    /**
     * Organisation ids compare as text. Spatie's stock team column is a bigint:
     * MySQL would read a UUID as its leading digits and match team 195 to
     * organisation "195a4567-…", and PostgreSQL refuses the comparison.
     */
    private static function organisationText(Builder $query, string $column): string
    {
        $grammar = $query->getGrammar();
        $wrapped = $grammar->wrap($column);

        return match (true) {
            // MariaDB's grammar extends MySQL's.
            $grammar instanceof MySqlGrammar => "CAST({$wrapped} AS CHAR(36))",
            // PostgreSQL prints a uuid in lower case, whatever case it was given in.
            $grammar instanceof PostgresGrammar => "lower(CAST({$wrapped} AS text))",
            default => "CAST({$wrapped} AS text)",
        };
    }

    /** @param  list<string>  $bindings */
    private static function orWhereText(Builder $query, string $comparison, array $bindings = []): void
    {
        // @phpstan-ignore argument.type (only grammar-wrapped column names, never a value)
        $query->orWhereRaw($comparison, $bindings);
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
