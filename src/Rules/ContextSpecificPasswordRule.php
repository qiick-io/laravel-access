<?php

declare(strict_types=1);

namespace Qiick\Access\Rules;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Validation\DataAwareRule;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;

/**
 * Rejects a password built from a context-specific word (NIST SP 800-63B-4
 * §3.1.1.2: verifiers SHALL compare against "context-specific words, such as
 * the name of the service, the username, and derivatives thereof"): the
 * product's words, and the account's email local part, name and username,
 * taken from the signed-in user and from the validated data.
 *
 * Matching ignores case, separators and digits added inside a word, and
 * undoes common letter substitutions, so "Qiick2026", "q-i-i-c-k" and "Q11ck"
 * all match "qiick". Words shorter than minimumWordLength() letters are
 * skipped, because short words occur inside unrelated passphrases.
 *
 * @api
 */
final class ContextSpecificPasswordRule implements DataAwareRule, ValidationRule
{
    /** @var array<array-key, mixed> */
    private array $data = [];

    /**
     * @param  list<string>  $words  the service's own words, matched whole
     */
    public function __construct(
        private readonly array $words,
        private readonly ?Authenticatable $account = null,
    ) {}

    /**
     * @param  array<array-key, mixed>  $data
     */
    public function setData(array $data): static
    {
        $this->data = $data;

        return $this;
    }

    /**
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value)) {
            return;
        }

        $letters = self::letters($value);
        // Keeps digits and the substitution symbols, so "@dm1n" still reads as "admin".
        $substituted = preg_replace('/[^\p{L}\p{N}@!$]+/u', '', mb_convert_case($value, MB_CASE_FOLD, 'UTF-8'));
        // One digit can stand for several letters, so each letter becomes a character class.
        $substitutions = ['a' => '[a4@]', 'e' => '[e3]', 'i' => '[i1!]', 'l' => '[l1]', 'o' => '[o0]', 's' => '[s5$]', 't' => '[t7]'];

        foreach ($this->contextWords() as $word) {
            // preg_replace returns null only on a bad pattern or invalid UTF-8, which validation never matches anyway.
            if (str_contains($letters, $word) || preg_match('/'.strtr($word, $substitutions).'/u', (string) $substituted) === 1) { // @pest-mutate-ignore:RemoveStringCast
                $fail('access::passwords.context_specific')->translate();

                return;
            }
        }
    }

    /**
     * The service's words whole, and each account value both whole and split
     * into its parts, so "Ada Lovelace" rejects "lovelace" on its own.
     *
     * @return array<int, string>
     */
    private function contextWords(): array
    {
        $words = array_map(self::letters(...), $this->words);

        foreach ([$this->account, $this->data] as $source) {
            // The username is NIST's own example; email and name identify the account just as well.
            foreach (['email', 'name', 'username'] as $field) {
                $value = data_get($source, $field);

                if (! is_string($value)) {
                    continue;
                }

                // Only the local part: the domain is shared by every account at that provider.
                $value = $field === 'email' ? strstr($value, '@', true) ?: $value : $value;
                $words = [...$words, self::letters($value), ...array_map(self::letters(...), preg_split('/[^\p{L}]+/u', $value) ?: [])];
            }
        }

        return array_filter($words, fn (string $word): bool => mb_strlen($word, 'UTF-8') >= $this->minimumWordLength());
    }

    /** Below four letters, words such as "it" or "max" would reject ordinary phrases. */
    public function minimumWordLength(): int
    {
        return 4;
    }

    /** Only the letters, case-folded, so separators and inserted digits do not hide a word. */
    private static function letters(string $value): string
    {
        // preg_replace returns null only on invalid UTF-8, which then matches nothing as ''.
        return (string) preg_replace('/[^\p{L}]+/u', '', mb_convert_case($value, MB_CASE_FOLD, 'UTF-8')); // @pest-mutate-ignore:RemoveStringCast
    }
}
