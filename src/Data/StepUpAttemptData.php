<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Qiick\Access\Enums\StepUpMethodEnum;

/**
 * A claimed attempt is verified against the policy that still applies.
 *
 * @internal
 */
final readonly class StepUpAttemptData
{
    /**
     * @param  array<string, mixed>  $options
     * @param  array{issuer: string, subject: string, nonce: string, verifier: string, redirect_uri: string}|null  $identity
     */
    public function __construct(
        public StepUpMethodEnum $method,
        public ?string $reference,
        public StepUpActionData $action,
        public string $version,
        public int $startedAt,
        public array $options,
        public ?array $identity,
        public bool $hasConfirmedName,
    ) {}
}
