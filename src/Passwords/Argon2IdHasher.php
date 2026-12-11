<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

use Illuminate\Hashing\Argon2IdHasher as LaravelArgon2IdHasher;

/**
 * Laravel's `argon2id` hashing driver with one change: it also verifies bcrypt
 * hashes, so passwords stored before the move to Argon2id keep working.
 *
 * bcrypt reads only the first 72 bytes. A bcrypt match on a submitted password
 * of 72 bytes or more proves only that prefix, so rehashing it would store
 * whatever the user typed after byte 72, typos included. Such a hash is kept
 * as it is (needsRehash() is false for it in this process) until the user
 * changes or resets the password; a product shows that prompt while
 * Hash::info() still reports bcrypt after sign-in.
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
    /** @var array<string, bool> bcrypt hashes matched by a password of 72 bytes or more */
    private array $prefixOnlyMatches = [];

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

        $isMatch = password_verify($value, $hashedValue);

        if ($isMatch && strlen($value) >= 72 && $this->info($hashedValue)['algoName'] === 'bcrypt') {
            $this->prefixOnlyMatches[$hashedValue] = true;
        }

        return $isMatch;
    }

    /**
     * @param  string  $hashedValue
     * @param  array<string, mixed>  $options
     */
    public function needsRehash($hashedValue, array $options = []): bool
    {
        return ! ($this->prefixOnlyMatches[$hashedValue] ?? false) && parent::needsRehash($hashedValue, $options);
    }
}
