<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Database\Connection;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\Query\Expression;
use Illuminate\Support\Str;
use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceRelationData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Data\ResourceTypeData;

/** Compiles registered typed facts to grouped, correlated term comparisons.
 *
 * @internal
 */
final class ResourcePredicateService
{
    public const string RECORDS = 'access_candidate';

    public const string GRANTS = 'access_grant';

    public function requestedScope(Builder $records, ResourceTypeData $resource, ResourceScopeData $scope): void
    {
        if ($scope->kind === 'boundary') {
            return;
        }

        $definition = $resource->scopes[$scope->kind] ?? null;

        if ($definition instanceof ResourceRelationData) {
            $records->whereExists($this->relation($records, $resource, $definition)
                ->where("access_related.{$definition->scopeColumn}", $scope->publicId));
        } elseif ($definition !== null) {
            $candidate = self::RECORDS;
            $records->where("{$candidate}.{$definition}", $scope->publicId);
        } else {
            $records->whereRaw('1 = 0');
        }
    }

    public function grantScope(Builder $grants, ResourceTypeData $resource, string $alias = self::GRANTS): void
    {
        $prefix = $alias;
        $candidate = self::RECORDS;
        $grants->where(function (Builder $scopes) use ($resource, $prefix, $candidate): void {
            $scopes->where("{$prefix}.scope_kind", 'boundary');

            foreach ($resource->scopes as $kind => $definition) {
                $scopes->orWhere(function (Builder $scope) use ($kind, $definition, $resource, $prefix, $candidate): void {
                    $scope->where("{$prefix}.scope_kind", $kind);

                    if ($definition instanceof ResourceRelationData) {
                        $scope->whereExists($this->relation($scope, $resource, $definition)
                            ->whereColumn("access_related.{$definition->scopeColumn}", "{$prefix}.scope_public_id"));
                    } else {
                        $scope->whereColumn("{$candidate}.{$definition}", "{$prefix}.scope_public_id");
                    }
                });
            }
        });
    }

    public function terms(Builder $grants, ResourceTypeData $resource, bool $hasVerifiedRoleBinding = false, string $alias = self::GRANTS, bool $hasUnrestrictedFastPath = false): void
    {
        $prefix = $alias;
        $database = $grants->getConnection();
        $count = $database->table('resource_grant_terms as access_total')
            ->whereColumn('access_total.grant_id', "{$prefix}.id")->selectRaw('count(*)');
        $requirements = $database->table('resource_grant_terms as access_requirement')->selectRaw('count(distinct access_requirement.requirement)')
            ->whereColumn('access_requirement.grant_id', 'access_term.grant_id')->whereColumn('access_requirement.branch', 'access_term.branch');
        $matches = $database->table('resource_grant_terms as access_term')
            ->selectRaw('1')->whereColumn('access_term.grant_id', "{$prefix}.id")
            // Flat alternatives: AND binds tighter than OR and this group
            // encloses every OR. SQLite before 3.46 has a fixed parser stack.
            ->where(function (Builder $matches) use ($resource, $hasVerifiedRoleBinding): void {
                $this->constant($matches);

                if ($hasVerifiedRoleBinding) {
                    $matches->orWhere('access_term.constraint_name', 'access.role-binding')->where('access_term.constraint_version', 1)
                        ->where('access_term.operator', 'equals')->where('access_term.operand_type', 'uuid');
                }

                foreach ($resource->attributes as $name => $attribute) {
                    $matches->orWhere('access_term.constraint_name', $name)->where('access_term.constraint_version', $attribute->version);

                    if ($attribute->relation === null) {
                        $this->comparison($matches, $attribute, self::RECORDS.'.'.$attribute->column);
                    } else {
                        $this->relationComparison($matches, $resource, $attribute, $attribute->relation);
                    }
                }
            })
            ->groupBy('access_term.grant_id', 'access_term.branch')
            ->having(new Expression('count(distinct access_term.requirement)'), '=', new RegisteredSqlExpression('('.$requirements->toSql().')'));
        $grants->where("{$prefix}.term_count", '=', $count);

        if (! $hasUnrestrictedFastPath) {
            $grants->whereExists($matches);

            return;
        }

        // The live count still has to agree. A single matching constant then
        // completes its whole branch without any candidate-dependent terms.
        $unrestricted = $database->table('resource_grant_terms as access_term')->selectRaw('1')
            ->whereColumn('access_term.grant_id', "{$prefix}.id");
        $this->constant($unrestricted);
        $unrestrictedSql = $unrestricted->toSql();
        $matchesSql = $matches->toSql();
        $termCount = $grants->getGrammar()->wrap("{$prefix}.term_count");
        $grants->whereRaw(new RegisteredSqlExpression(
            "case when {$termCount} = 1 and exists ({$unrestrictedSql}) then 1 when exists ({$matchesSql}) then 1 else 0 end = 1",
        ), [...$unrestricted->getBindings(), ...$matches->getBindings()]);
    }

    private function constant(Builder $term): void
    {
        $term->where('access_term.constraint_name', 'access.true')
            ->where('access_term.constraint_version', 1)->where('access_term.operator', 'constant_true');
    }

    private function relation(Builder $builder, ResourceTypeData $resource, ResourceRelationData $relation): Builder
    {
        $candidate = self::RECORDS;
        $related = $builder->getConnection()->table("{$relation->table} as access_related")
            ->selectRaw('1')->whereColumn("access_related.{$relation->recordColumn}", "{$candidate}.{$resource->recordColumn}");

        if ($relation->organisationColumn !== null) {
            $related->whereColumn("access_related.{$relation->organisationColumn}", "{$candidate}.{$resource->organisationColumn}");
        }

        return $related;
    }

    private function relationComparison(Builder $term, ResourceTypeData $resource, ResourceAttributeData $attribute, ResourceRelationData $relation): void
    {
        $related = $this->relation($term, $resource, $relation);
        $column = "access_related.{$attribute->column}";
        $matching = clone $related;
        $this->comparison($matching, $attribute, $column);
        $term->whereExists($matching);

        $allRowsOperators = array_intersect($attribute->operators, [
            'not_equals', 'not_prefix', 'at_most', 'at_least', 'empty', 'less_than', 'at_or_below', 'greater_than', 'at_or_above',
        ]);

        if ($allRowsOperators !== []) {
            // CASE counts SQL unknown as a failed comparison and keeps the
            // predicate within the fixed SQLite parser stack under host queries.
            $comparison = $related->newQuery();
            $this->comparison($comparison, $attribute, $column);
            $predicate = Str::after($comparison->getGrammar()->compileWheres($comparison), 'where ');
            $term->whereNotExists($related->whereIn('access_term.operator', $allRowsOperators)
                ->whereRaw(new RegisteredSqlExpression("case when {$predicate} then 0 else 1 end = 1"), $comparison->getBindings()));
        }
    }

    private function comparison(Builder $query, ResourceAttributeData $attribute, string $column): void
    {
        // One operator needs no OR group, which keeps the SQL shallow for
        // SQLite before 3.46.
        if (count($attribute->operators) === 1) {
            [$operator] = $attribute->operators;
            $query->where('access_term.operator', $operator)->where('access_term.operand_type', $this->operandType($attribute, $operator));
            $this->operator($query, $attribute, $operator, $column);

            return;
        }

        $query->where(function (Builder $operations) use ($attribute, $column): void {
            $operations->whereRaw('1 = 0');

            // Each operator() predicate joins its alternative with AND only.
            foreach ($attribute->operators as $operator) {
                $operations->orWhere('access_term.operator', $operator)
                    ->where('access_term.operand_type', $this->operandType($attribute, $operator));
                $this->operator($operations, $attribute, $operator, $column);
            }
        });
    }

    private function operandType(ResourceAttributeData $attribute, string $operator): string
    {
        return in_array($operator, ['empty', 'not_empty'], true) ? 'none' : $attribute->operandType;
    }

    private function operator(Builder $query, ResourceAttributeData $attribute, string $operator, string $column): void
    {
        if ($attribute->compiler !== null) {
            $query->where(static function (Builder $predicate) use ($attribute, $operator, $column): void {
                $attribute->compiler->constrain($predicate, $operator, $column, "access_term.value_{$attribute->operandType}");

                if ($predicate->wheres === []) {
                    $predicate->whereRaw('1 = 0');
                }
            });

            return;
        }

        $grammar = $query->getGrammar();
        $value = $grammar->wrap("access_term.value_{$attribute->operandType}");
        $actual = $grammar->wrap($column);
        $driver = self::databaseEngine($query->getConnection());
        $collation = self::exactCollation($driver);
        $actualExact = $attribute->operandType === 'text' ? "{$actual} COLLATE {$collation}" : $actual;
        $length = $driver === 'sqlite' ? 'length' : 'char_length';
        $prefix = "substr({$actual}, 1, {$length}({$value})) COLLATE {$collation} = {$value} AND substr({$actual}, {$length}({$value}) + 1, 1) = '/'";
        $contains = match ($driver) {
            'pgsql' => "strpos({$actual}, {$value}) > 0",
            'sqlite' => "instr({$actual}, {$value}) > 0",
            default => "locate({$value}, {$actualExact}) > 0",
        };

        if (in_array($operator, ['at_most', 'at_least'], true)) {
            $this->ordinal($query, $attribute, $operator, $actualExact);

            return;
        }

        // The only SQL substitutions are quoted registry column identifiers,
        // fixed operand columns and driver-specific built-ins. Values stay in rows.
        $query->whereRaw(new RegisteredSqlExpression(match ($operator) {
            'equals' => "{$actualExact} = {$value}",
            'not_equals' => "({$actual} IS NULL OR {$actualExact} <> {$value})",
            'prefix' => "({$actualExact} = {$value} OR {$prefix})",
            'not_prefix' => "({$actual} IS NULL OR NOT ({$actualExact} = {$value} OR {$prefix}))",
            'empty' => $attribute->operandType === 'text' ? "({$actual} IS NULL OR trim({$actual}) = '')" : "{$actual} IS NULL",
            'not_empty' => $attribute->operandType === 'text' ? "({$actual} IS NOT NULL AND trim({$actual}) <> '')" : "{$actual} IS NOT NULL",
            'less_than' => "{$actualExact} < {$value}",
            'at_or_below' => "{$actualExact} <= {$value}",
            'greater_than' => "{$actualExact} > {$value}",
            'at_or_above' => "{$actualExact} >= {$value}",
            'contains' => $contains,
            default => '1 = 0',
        }));
    }

    public static function exactText(Builder $query, string $column, string $driver): string
    {
        return $query->getGrammar()->wrap($column).' COLLATE '.self::exactCollation($driver);
    }

    public static function exactCollation(string $driver): string
    {
        return match ($driver) {
            'mysql' => 'utf8mb4_0900_bin',
            'mariadb' => 'utf8mb4_nopad_bin',
            'pgsql' => '"C"',
            default => 'BINARY',
        };
    }

    /** MariaDB and MySQL need different collations even behind the same driver. */
    public static function databaseEngine(ConnectionInterface $connection): string
    {
        if ($connection instanceof MySqlConnection) {
            return $connection->isMaria() ? 'mariadb' : 'mysql';
        }

        return $connection instanceof Connection ? $connection->getDriverName() : '';
    }

    private function ordinal(Builder $query, ResourceAttributeData $attribute, string $operator, string $column): void
    {
        $query->where(function (Builder $levels) use ($attribute, $operator, $column): void {
            foreach ($attribute->order as $rank => $level) {
                $covered = $operator === 'at_most' ? array_slice($attribute->order, 0, $rank + 1) : array_slice($attribute->order, $rank);
                $levels->orWhere('access_term.value_text', $level)->whereIn(new RegisteredSqlExpression($column), $covered);
            }
        });
    }
}
