<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/** Registered SQL relation proving scope containment through a candidate key and boundary.
 *
 * @api
 */
final readonly class ResourceRelationData
{
    public function __construct(
        public string $table,
        public string $recordColumn,
        public string $scopeColumn,
        public ?string $organisationColumn,
    ) {}
}
