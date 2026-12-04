<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use DateTimeImmutable;

/** A retained grant revision, including the retirement evidence used in reconciliation.
 *
 * @api
 */
final readonly class ResourceGrantInventoryData
{
    public function __construct(
        public string $publicId,
        public ResourceGrantData $grant,
        public ?DateTimeImmutable $revokedAt,
        public ?string $revocationReason,
    ) {}
}
