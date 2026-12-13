<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/** Registers trace-only grant provenance with the no-argument constructor.
 *
 * @api
 */
final readonly class ResourceSourceData
{
    public function __construct(
        /** @internal Optional live witness table, pending product adoption. */
        public ?string $table = null,
        /** @internal Public identity column on the live witness table. */
        public string $publicIdColumn = 'public_id',
        /** @internal Clause slot column on the live witness table. */
        public string $slotColumn = 'slot',
        /** @internal Revision column on the live witness table. */
        public string $revisionColumn = 'revision',
        /** @internal Organisation boundary column on the live witness table. */
        public ?string $organisationColumn = 'organisation_id',
        /** @internal Principal binding column on the live witness table. */
        public ?string $principalColumn = null,
    ) {}
}
