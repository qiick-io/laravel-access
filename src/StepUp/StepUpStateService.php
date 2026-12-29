<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Qiick\Access\Enums\StepUpMethodEnum;

/**
 * State can only be changed inside its account's transaction.
 *
 * @internal
 */
final class StepUpStateService
{
    /** A passkey failure belongs to the individual credential. */
    public static function factorKey(StepUpMethodEnum $method, ?string $credentialId = null): string
    {
        $key = 'factor:'.$method->value;

        return $method === StepUpMethodEnum::Passkey && $credentialId !== null ? $key.':'.hash('sha256', $credentialId) : $key;
    }

    /** @param array<string, array{expires: ?int, value: mixed}> $entries */
    public function __construct(public array $entries)
    {
        $now = now()->getTimestamp();
        $this->entries = array_filter($entries, static fn (array $entry): bool => $entry['expires'] === null || $entry['expires'] > $now);
    }

    public function get(string $key): mixed
    {
        return $this->entries[$key]['value'] ?? null;
    }

    public function put(string $key, mixed $value, ?int $expires = null): void
    {
        $this->entries[$key] = ['expires' => $expires, 'value' => $value];
    }

    public function take(string $key): mixed
    {
        $value = $this->get($key);
        unset($this->entries[$key]);

        return $value;
    }

    public function forgetSession(string $prefix): void
    {
        foreach (array_keys($this->entries) as $key) {
            if (str_starts_with($key, $prefix)) {
                unset($this->entries[$key]);
            }
        }
    }

    public function expiresAt(): ?int
    {
        $expiries = array_filter(array_column($this->entries, 'expires'), is_int(...));

        return $expiries === [] ? null : min($expiries);
    }
}
