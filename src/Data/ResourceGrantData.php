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
     * @param  string  $subject  public UUID for a principal, group or role, or the registered audience name
     * @param  array<string, mixed>  $constraints
     * @param  array<string, scalar|null>  $metadata
     */
    public function __construct(
        public GrantSubjectEnum $subjectKind,
        public string $subject,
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

    /**
     * Intersect a credential ceiling arm with the selected role's live grants.
     * The writer validates the role UUID and the subject's ceiling type.
     *
     * @return array{'access.role-binding': array{version: 1, mode: 'allowlist', values: list{string}}}
     */
    public static function roleBinding(string $rolePublicId): array
    {
        return ['access.role-binding' => ['version' => 1, 'mode' => 'allowlist', 'values' => [$rolePublicId]]];
    }
}
