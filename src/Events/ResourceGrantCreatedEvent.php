<?php

declare(strict_types=1);

namespace Qiick\Access\Events;

/** Sanitized notification of a committed resource grant creation.
 *
 * @api
 */
final readonly class ResourceGrantCreatedEvent
{
    public function __construct(
        public string $publicId,
        public ?string $organisationId,
        public string $resourceType,
        public string $action,
    ) {}
}
