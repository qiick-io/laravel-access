<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/**
 * Contains only wire-safe fields, with audit details kept separately.
 *
 * @internal
 */
final readonly class StepUpResponseData
{
    /** @param array<string, mixed> $body */
    public function __construct(
        public int $status,
        public array $body,
        public bool $isSessionTerminated = false,
        public ?string $continuation = null,
    ) {}
}
