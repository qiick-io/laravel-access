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
     *
     * @param  array{id: string, user: int|string, version: string, verified_at: int}|null  $receipt
     *                                                                                                Trusted session state created after the product successfully used a sign-in recovery code.
     */
    public function __construct(
        public bool $canConfirm,
        public ?string $replacementPurpose = null,
        public bool $isPreflight = false,
        public ?array $receipt = null,
    ) {}
}
