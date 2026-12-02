<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use DateTimeImmutable;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\GrantSubjectEnum;

/** Complete grant assignment passed through the validated write path.
 *
 * @api
 */
final readonly class ResourceGrantData
{
    /**
     * @param  array<string, mixed>  $constraints
     * @param  array<string, scalar|null>  $metadata
     */
    public function __construct(
        public GrantSubjectEnum $subjectKind,
        public int|string $subject,
        public ?string $organisationId,
        public string $resourceType,
        public ResourceScopeData $scope,
        public string $actionKey,
        public GrantEffectEnum $effect,
        public array $constraints = [],
        public ?int $bundleVersion = null,
        public ?DateTimeImmutable $startsAt = null,
        public ?DateTimeImmutable $expiresAt = null,
        public string $source = 'manual',
        public ?string $sourcePublicId = null,
        public ?int $sourceSlot = null,
        public ?int $sourceRevision = null,
        public array $metadata = [],
    ) {}
}
