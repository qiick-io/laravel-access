<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

use Illuminate\Hashing\Argon2IdHasher as LaravelArgon2IdHasher;
use Normalizer;

/**
 * Hashes NFKC-normalised passwords with Argon2id. Existing Argon2id hashes
 * can still match the original bytes and upgrade during the next sign-in.
 *
 * A bcrypt hash is accepted only for a submitted password of fewer than 72
 * bytes with no NUL byte. bcrypt hashed only the first 72 bytes of the
 * original, and PHP's verifier stops at a NUL, so a match on 72 bytes or more
 * cannot prove the original had no suffix, and the rehash would replace it
 * with that prefix or with whatever was typed after it. A shorter match proves
 * the complete original: a longer one would have matched only at 72 bytes. So
 * the ordinary rehash on sign-in and the forced one (logoutOtherDevices()) are
 * both safe. A user whose legacy password is 72 bytes or longer resets it
 * through the normal reset flow.
 *
 * New hashes use Laravel's Argon2id format. A bcrypt hash is legacy
 * only: needsRehash() is true for it, so with `hashing.rehash_on_login` the
 * next successful sign-in replaces it with Argon2id, and the `hashed` cast
 * still refuses to store one (verifyConfiguration() accepts Argon2id only).
 * Any other algorithm (argon2i, MD5-crypt, DES, a plain string) never
 * verifies, whatever `hashing.argon.verify` says.
 *
 * @internal
 */
final class Argon2IdHasher extends LaravelArgon2IdHasher
{
    /**
     * Keeps the standard hash format and Laravel's configured costs.
     *
     * @param  string  $value
     * @param  array<string, mixed>  $options
     */
    public function make(#[\SensitiveParameter] $value, array $options = []): string
    {
        return parent::make(self::normalize($value), $options);
    }

    /**
     * @param  string  $value
     * @param  string|null  $hashedValue
     * @param  array<string, mixed>  $options
     */
    public function check(#[\SensitiveParameter] $value, $hashedValue, array $options = []): bool
    {
        // Laravel's info() would read null as an unknown algorithm too; the guard keeps the types exact.
        if (! is_string($hashedValue)) {
            return false; // @pest-mutate-ignore:RemoveEarlyReturn
        }

        return match ($this->info($hashedValue)['algoName']) {
            'argon2id' => $this->isArgon2idMatch($value, $hashedValue),
            // Prove the original bcrypt secret in full before normalising it on rehash.
            'bcrypt' => strlen($value) < 72 && ! str_contains($value, "\0") && password_verify($value, $hashedValue),
            default => false,
        };
    }

    /**
     * Laravel asks this after validating credentials. The normalisation upgrade
     * is due even when the stored algorithm and costs already match.
     *
     * @param  string  $hashedValue
     * @param  array<string, mixed>  $options
     */
    public function needsRehash($hashedValue, array $options = []): bool
    {
        return parent::needsRehash($hashedValue, $options)
            || app(LegacyPasswordRehashService::class)->isPending($hashedValue);
    }

    /**
     * Keeps existing byte strings verifiable where there is no valid Unicode
     * representation. New passwords validated by the policy must be UTF-8.
     */
    private static function normalize(#[\SensitiveParameter] string $value): string
    {
        $normalized = Normalizer::normalize($value, Normalizer::FORM_KC);

        return is_string($normalized) ? $normalized : $value;
    }

    private function isArgon2idMatch(#[\SensitiveParameter] string $value, string $hash): bool
    {
        $normalized = self::normalize($value);

        if (password_verify($normalized, $hash)) {
            return true;
        }

        if ($normalized === $value || ! password_verify($value, $hash)) {
            return false;
        }

        app(LegacyPasswordRehashService::class)->markPending($hash);

        return true;
    }
}
