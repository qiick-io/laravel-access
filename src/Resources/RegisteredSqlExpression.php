<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Contracts\Database\Query\Expression;
use Illuminate\Database\Grammar;
use InvalidArgumentException;

/** SQL assembled only from quoted registry identifiers or a framework query.
 *
 * @internal
 */
final readonly class RegisteredSqlExpression implements Expression
{
    public function __construct(private string $sql)
    {
        if (trim($sql) === '') {
            throw new InvalidArgumentException('A registered SQL expression must contain a predicate or projection.');
        }
    }

    public function getValue(Grammar $grammar): string
    {
        return $this->sql;
    }
}
