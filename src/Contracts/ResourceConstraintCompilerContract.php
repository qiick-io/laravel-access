<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Illuminate\Database\Query\Builder;

/** Compiles a registered typed operand against the resource attribute within one grant.
 *
 * @internal
 */
interface ResourceConstraintCompilerContract
{
    /**
     * The candidate and term columns have already been selected by the
     * registry. Use bound values and append a Boolean SQL predicate.
     * The package groups it inside the complete grant and adds the
     * resource and relation boundary independently.
     */
    public function constrain(Builder $predicate, string $operator, string $candidateColumn, string $operandColumn): void;
}
