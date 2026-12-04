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
     * For the supported `equals` operator, append a WHERE predicate using the
     * qualified candidate and operand columns as needed. A credential check
     * can compare the operand column against a bound request value. Use the
     * builder's connection for correlated subqueries and bind runtime values.
     * The package groups the predicate and applies the grant and relation boundaries.
     */
    public function constrain(Builder $predicate, string $operator, string $candidateColumn, string $operandColumn): void;
}
