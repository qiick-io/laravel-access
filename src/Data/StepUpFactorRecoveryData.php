<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/**
 * Product-owned factor replacement policy and optional server-held sign-in evidence.
 *
 * @api
 */
final readonly class StepUpFactorRecoveryData
{
    /**
     * A continuation can remain eligible after a previous mutation removed a
     * factor. Set canConfirm only when recovery is allowed with the current factors.
     * replacementPurpose must differ from the purpose being consumed, or one
     * code allows repeated factor changes until freshness ends.
     */
    public function __construct(
        public bool $canConfirm,
        public ?string $replacementPurpose = null,
        public bool $isPreflight = false,
        public ?StepUpSignInRecoveryReceiptData $receipt = null,
    ) {}
}
