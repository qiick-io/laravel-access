<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

use Illuminate\Hashing\Argon2IdHasher as LaravelArgon2IdHasher;

/**
 * Laravel's `argon2id` hashing driver with one change: it also verifies bcrypt
 * hashes, so passwords stored before the move to Argon2id keep working.
 *
 * New hashes are always Argon2id (make() is Laravel's). A bcrypt hash is legacy
 * only: needsRehash() is true for it, so with `hashing.rehash_on_login` the
 * next successful sign-in replaces it with Argon2id, and the `hashed` cast
 * still refuses to store one (verifyConfiguration() accepts Argon2id only), so
 * nothing can write a bcrypt hash back. Any other algorithm (argon2i, MD5-crypt,
 * DES, a plain string) never verifies, whatever `hashing.argon.verify` says.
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
        if (! is_string($hashedValue) || ! in_array($this->info($hashedValue)['algoName'], ['argon2id', 'bcrypt'], true)) {
            return false;
        }

        return password_verify($value, $hashedValue);
    }
}
