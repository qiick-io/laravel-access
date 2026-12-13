<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Closure;
use Illuminate\Database\Query\Builder;

/** Rebuilds the authorized SQL relation for the current execution context.
 *
 * @api
 */
final readonly class PerimeterConstraintData
{
    /**
     * @internal Constructed by the evaluator. Products supply a perimeter request.
     *
     * @param  Closure(): Builder  $build
     */
    public function __construct(
        private Closure $build,
    ) {}

    /**
     * Returns only record, boundary and optional field keys. The guard forces
     * primary PDO even when the product has configured read replicas.
     */
    public function query(): Builder
    {
        $query = ($this->build)();
        $query->useWritePdo();

        return $query;
    }
}
