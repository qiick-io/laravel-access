<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Contracts\Database\Query\Expression;
use Illuminate\Database\Grammar;

/** SQL assembled only from quoted registry identifiers or a framework query.
 *
 * @internal
 */
final readonly class RegisteredSqlExpression implements Expression
{
    public function __construct(private string $sql) {}

    public function getValue(Grammar $grammar): string
    {
        return $this->sql;
    }
}
