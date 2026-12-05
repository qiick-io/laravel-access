<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Closure;
use Illuminate\Database\Query\Builder;
use Qiick\Access\Data\PerimeterConstraintData;
use Qiick\Access\Data\PerimeterRequestData;

/** Reuses lazy constraints and SQL for live representatives within one Laravel scope.
 *
 * @internal
 */
final class PerimeterMemoService
{
    /** @var array<string, PerimeterConstraintData> */
    private array $constraints = [];

    /** @var array<string, Builder> */
    private array $representatives = [];

    /** @param Closure(): PerimeterConstraintData $create */
    public function constraint(PerimeterRequestData $request, ?string $candidate, Closure $create): PerimeterConstraintData
    {
        // The resolver can associate proof with the request object's identity.
        // Each stored factory retains that object until the scope is cleared.
        $key = serialize([spl_object_id($request), $candidate]);

        if ($this->isFull($this->constraints) && ! isset($this->constraints[$key])) {
            $this->constraints = [];
        }

        return $this->constraints[$key] ??= $create();
    }

    public function representatives(Builder $eligible): Builder
    {
        // The freshly compiled SQL and bindings include the verified lane,
        // membership and provenance shape, action, boundary and time window.
        // Reusing this subquery never reuses any of the rows it returns.
        $eligible->select([
            'access_grant.id', 'access_grant.scope_kind', 'access_grant.scope_public_id', 'access_grant.predicate_digest',
        ]);
        $sql = $eligible->toSql();
        $bindings = $eligible->getBindings();
        $key = serialize([spl_object_id($eligible->getConnection()), $sql, $bindings]);

        if ($this->isFull($this->representatives) && ! isset($this->representatives[$key])) {
            $this->representatives = [];
        }

        $alias = $eligible->getGrammar()->wrapTable('access_grant');

        return $this->representatives[$key] ??= self::groupRepresentatives(
            $eligible->newQuery()->from(new RegisteredSqlExpression("({$sql}) as {$alias}"))->addBinding($bindings, 'from'),
        );
    }

    public static function groupRepresentatives(Builder $eligible): Builder
    {
        return $eligible->select([])->selectRaw('min(access_grant.id) as grant_id')
            ->groupBy('access_grant.scope_kind', 'access_grant.scope_public_id', 'access_grant.predicate_digest');
    }

    public function flush(): void
    {
        $this->constraints = [];
        $this->representatives = [];
    }

    /**
     * Bound retained SQL and request objects in long jobs.
     *
     * @param  array<string, mixed>  $entries
     */
    private function isFull(array $entries): bool
    {
        $entryLimit = 128;

        return count($entries) >= $entryLimit;
    }
}
