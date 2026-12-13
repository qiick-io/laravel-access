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
     * @param  list<string>  $operators  Supported operators. Public operators are equals, prefix and at_most.
     * @param  list<string>  $order  Least to most restrictive for ordinal bounds.
     * @param  string|null  $pageIndexName  Product index on the boundary, value and record key for equality or ordinal pages.
     */
    public function __construct(
        public string $column,
        public string $operandType,
        /**
         * The @api values are equals, prefix and at_most.
         * The @internal values are not_equals, not_prefix, at_least, empty,
         * not_empty, less_than, at_or_below, greater_than, at_or_above, contains
         * and custom operators. These await product adoption.
         */
        public array $operators,
        public int $version = 1,
        public array $order = [],
        public ?ResourceRelationData $relation = null,
        /** Public with the `equals` operator. Other compiler operators are internal. */
        public ?ResourceConstraintCompilerContract $compiler = null,
        public ?string $pageIndexName = null,
    ) {}
}
