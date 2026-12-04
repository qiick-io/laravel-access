<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Illuminate\Database\Query\Builder;

/** Compiles a registered typed operand against the resource attribute within one grant.
 *
 * @api
 */
interface ResourceConstraintCompilerContract
{
    /**
     * For the supported `equals` operator, append a grouped WHERE predicate
     * comparing the supplied qualified candidate and operand columns. Use the
     * builder's connection for correlated subqueries and bind runtime values.
     * The package applies the surrounding grant and relation boundaries.
     */
    public function constrain(Builder $predicate, string $operator, string $candidateColumn, string $operandColumn): void;
}
