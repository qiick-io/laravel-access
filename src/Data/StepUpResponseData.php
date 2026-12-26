<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/**
 * What StepUpService::begin() and verify() answer: the HTTP status and the
 * wire-safe body. Audit details are kept separately.
 *
 * @api
 */
final readonly class StepUpResponseData
{
    /**
     * @internal Only the package builds a response.
     *
     * @param  array<string, mixed>  $body
     */
    public function __construct(
        public int $status,
        public array $body,
        public bool $isSessionTerminated = false,
        public ?string $continuation = null,
    ) {}
}
