<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Qiick\Access\Enums\StepUpMethodEnum;

/**
 * Method and time evidence, stored under the authenticated account and session.
 *
 * @api
 */
final readonly class StepUpConfirmationData
{
    public function __construct(
        public StepUpMethodEnum $method,
        public string $version,
        public int $verifiedAt,
        public StepUpActionData $action,
        public ?StepUpIdentityData $identity = null,
    ) {}
}
