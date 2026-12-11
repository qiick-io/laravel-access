<?php

declare(strict_types=1);

namespace Qiick\Access\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use RuntimeException;

/**
 * Rejects a password found in the local blocklist of common and breached
 * passwords (NIST SP 800-63B-4: verifiers SHALL compare against a blocklist).
 * The list ships with the package, so the check makes no network call; the
 * opt-in Have I Been Pwned check covers the long tail. Matching is exact and
 * case-insensitive, because a blocklisted word stays guessable in any case.
 * The list's source and licence are in resources/data/common-passwords.LICENSE.
 *
 * @api
 */
final class CommonPasswordRule implements ValidationRule
{
    /** @var array<int|string, int>|null Immutable package data, so one copy per process is safe under Octane. */
    private static ?array $blocklist = null;

    /**
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (is_string($value) && isset(self::blocklist()[mb_strtolower($value, 'UTF-8')])) {
            $fail('access::passwords.common')->translate();
        }
    }

    /**
     * Numeric entries become integer keys; isset() casts the lookup the same way.
     *
     * @return array<int|string, int>
     */
    private static function blocklist(): array
    {
        // A missing list fails closed instead of accepting every password. Reloading
        // on every call would give the same list, only slower.
        return self::$blocklist ??= array_flip(file(dirname(__DIR__, 2).'/resources/data/common-passwords.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) // @pest-mutate-ignore:CoalesceEqualToEqual
            ?: throw new RuntimeException('The password blocklist resources/data/common-passwords.txt is missing or empty.'));
    }
}
