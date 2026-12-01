<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Qiick\Access\Contracts\ResourceConstraintCompilerContract;

/** Describes a typed constraint and where its candidate value comes from.
 *
 * @api
 */
final readonly class ResourceAttributeData
{
    /**
     * @param  list<string>  $operators  Operators supported by this constraint kind.
     * @param  list<string>  $order  Least to most restrictive for ordinal bounds.
     */
    public function __construct(
        public string $column,
        public string $operandType,
        public array $operators,
        public int $version = 1,
        public array $order = [],
        public ?ResourceRelationData $relation = null,
        public ?ResourceConstraintCompilerContract $compiler = null,
    ) {}
}
