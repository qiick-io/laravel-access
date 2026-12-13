<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

/**
 * Carries a verified legacy hash to Laravel's subsequent needsRehash() call.
 * The hasher resolves this in the current request or job, retaining only the
 * hash during that lifecycle. Argon2id itself has no normalisation marker.
 *
 * @internal
 */
final class LegacyPasswordRehashService
{
    /** @var array<string, bool> */
    private array $pending = [];

    public function markPending(string $hash): void
    {
        $this->pending[$hash] = true;
    }

    public function isPending(string $hash): bool
    {
        return $this->pending[$hash] ?? false;
    }
}
