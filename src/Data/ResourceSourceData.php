<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/** Source provenance rules. A live source exposes a boundary and revision witness.
 *
 * @api
 */
final readonly class ResourceSourceData
{
    public function __construct(
        public ?string $table = null,
        public string $publicIdColumn = 'public_id',
        public string $slotColumn = 'slot',
        public string $revisionColumn = 'revision',
        public ?string $organisationColumn = 'organisation_id',
        public ?string $principalColumn = null,
    ) {}
}
