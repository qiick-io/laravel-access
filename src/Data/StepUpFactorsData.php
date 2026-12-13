<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/**
 * Live factor inventory, including enrolled factors that the browser cannot use.
 *
 * @api
 */
final readonly class StepUpFactorsData
{
    /** @param list<string> $passkeyIds Base64url credential IDs owned by this user */
    public function __construct(
        public string $credentialVersion,
        public bool $hasPassword,
        public bool $hasTotp = false,
        public array $passkeyIds = [],
        public ?string $webauthnHandle = null,
        public ?string $issuer = null,
        public ?string $subject = null,
        public bool $hasRecoveryCode = false,
        public bool $isRecoveredSession = false,
        public ?string $totpGeneration = null,
    ) {}
}
