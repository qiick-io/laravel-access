<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Qiick\Access\Enums\StepUpRequirementEnum;
use Qiick\Access\StepUp\StepUpService;

/**
 * A product resolves these values from live state and its route policy.
 *
 * @api
 */
final readonly class StepUpActionData
{
    public function __construct(
        public string $purpose,
        public string $fingerprint,
        public StepUpRequirementEnum $requirement,
        public bool $requiresSingleUse = false,
        public ?string $typedName = null,
        public int $freshness = StepUpService::FRESHNESS,
        public ?string $continuation = null,
    ) {}

    public function needsProof(): bool
    {
        return $this->requiresSingleUse || $this->typedName !== null || $this->requirement !== StepUpRequirementEnum::Recent;
    }

    /** Compare fingerprints as opaque strings, including when both look numeric. */
    public function matches(self $action): bool
    {
        return get_object_vars($this) === get_object_vars($action);
    }
}
