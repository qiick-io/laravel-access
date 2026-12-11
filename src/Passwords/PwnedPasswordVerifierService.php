<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Log;
use Illuminate\Validation\NotPwnedVerifier;

/**
 * Laravel's Have I Been Pwned verifier, bounded. Used only when a product
 * turns the breach check on: the k-anonymity range API receives the first five
 * characters of the password's SHA-1 hash, never the password.
 *
 * @internal
 */
final class PwnedPasswordVerifierService extends NotPwnedVerifier
{
    public const string RANGE_URL = 'https://api.pwnedpasswords.com/range/';

    public function __construct(Factory $factory)
    {
        // Seconds: a slow lookup must not hold a sign-up or password change.
        parent::__construct($factory, 3);
    }

    /**
     * Sends a padded range request to the fixed provider. An outage permits the
     * password (the local blocklist still applied) and logs the HTTP status only,
     * since the request URL contains the hash prefix.
     *
     * @param  string  $hashPrefix
     * @return Collection<int, non-falsy-string>
     */
    protected function search($hashPrefix): Collection
    {
        try {
            $response = $this->factory->withHeader('Add-Padding', 'true')
                ->withoutRedirecting()
                ->connectTimeout($this->timeout)
                ->timeout($this->timeout)
                ->get(self::RANGE_URL.$hashPrefix);
        } catch (ConnectionException) {
            $response = null;
        }

        if ($response === null || ! $response->ok()) {
            Log::warning('Pwned Passwords lookup unavailable.', ['http_status' => $response?->status()]);

            return new Collection;
        }

        return str($response->body())->trim()->explode("\n")->filter(fn (string $line): bool => str_contains($line, ':'))->values();
    }
}
