<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

use Illuminate\Hashing\Argon2IdHasher as LaravelArgon2IdHasher;

/**
 * Laravel's `argon2id` hashing driver with one change: it also verifies bcrypt
 * hashes, so passwords stored before the move to Argon2id keep working.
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
 * New hashes are always Argon2id (make() is Laravel's). A bcrypt hash is legacy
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

        $isAccepted = match ($this->info($hashedValue)['algoName']) {
            'argon2id' => true,
            'bcrypt' => strlen($value) < 72 && ! str_contains($value, "\0"),
            default => false,
        };

        return $isAccepted && password_verify($value, $hashedValue);
    }
}
