<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/**
 * Trusted server-held evidence of a successful recovery-code sign-in.
 *
 * @api
 */
final readonly class StepUpSignInRecoveryReceiptData
{
    /**
     * Mint one random receipt ID per successful recovery sign-in. Return that
     * same ID on subsequent requests so the account can enforce single use.
     */
    public function __construct(
        public string $id,
        public int|string $userId,
        public string $credentialVersion,
        public int $verifiedAt,
    ) {}
}
