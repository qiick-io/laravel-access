<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/**
 * Claims from the product OIDC client's validated ID token.
 *
 * @api
 */
final readonly class StepUpIdentityData
{
    /** @param list<string> $amr */
    public function __construct(
        public string $issuer,
        public string $subject,
        public string $nonce,
        public int $authenticatedAt,
        public ?string $acr = null,
        public array $amr = [],
    ) {}
}
