<?php

declare(strict_types=1);

namespace Qiick\Access\Rules;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Validation\DataAwareRule;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;
use Normalizer;

/**
 * Rejects a password that is a context-specific word in disguise (NIST SP
 * 800-63B-4 §3.1.1.2: verifiers SHALL compare the entire password against
 * "context-specific words, such as the name of the service, the username, and
 * derivatives thereof"): the product's words, and the account's email (whole
 * and its local part), name and username.
 *
 * The whole password is compared, never a substring: it matches a word when,
 * after Unicode NFKC normalisation and case folding, its letters spell exactly
 * that word, in order, and every other character is a separator, digit or
 * symbol placed anywhere, or one of the substitutions below standing for the
 * next letter of the word. In a password without any letter, a digit inside
 * the word is no decoration: "1154-2026" matches "lisa", but random digits that
 * only contain 1, 1, 5 and 4 in that order do not. The word may repeat
 * ("qiick-qiick-qiick"). So "Qiick-2026!", "q.i.i.c.k" and "Q1!ck_2026" match
 * "qiick", while "Willow-copper-orbit" does not match "will". Words shorter
 * than minimumWordLength() letters are skipped.
 *
 * @api
 */
final class ContextSpecificPasswordRule implements DataAwareRule, ValidationRule
{
    /** @var array<array-key, mixed> */
    private array $data = [];

    /**
     * @param  list<string>  $words  the service's own words
     * @param  Authenticatable|array<string, mixed>|null  $account  the account whose password is set; its email, name and username are read
     * @param  bool  $isOwnerExplicit  true when $account names the owner, so the validated data adds no words
     */
    public function __construct(
        private readonly array $words,
        private readonly Authenticatable|array|null $account = null,
        private readonly bool $isOwnerExplicit = false,
    ) {}

    /**
     * The same words for another account: the password owner a reset, an
     * admin edit or provisioning resolved, instead of the signed-in user. Only
     * the owner's attributes count, never other fields of the validated data,
     * so a form request and validatedHash() agree for the same owner.
     *
     * @param  Authenticatable|array<string, mixed>  $account
     */
    public function forAccount(Authenticatable|array $account): self
    {
        return new self($this->words, $account, true);
    }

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
    public function validate(string $attribute, #[\SensitiveParameter] mixed $value, Closure $fail): void
    {
        // An overlong value already fails the length rule; skipping it bounds the work.
        if (! is_string($value) || mb_strlen($value, 'UTF-8') > $this->maxPasswordLength()) {
            return;
        }

        $password = mb_str_split(self::fold($value), 1, 'UTF-8');

        foreach ($this->contextWords() as $word) {
            if (self::spells($password, mb_str_split($word, 1, 'UTF-8'))) {
                $fail('access::passwords.context_specific')->translate();

                return;
            }
        }
    }

    /** Below four letters, words such as "it" or "max" would reject ordinary phrases. */
    public function minimumWordLength(): int
    {
        return 4;
    }

    /**
     * Above the policy maximum (128), so every password the policy can accept
     * is checked. A product that raises Password::max() above this leaves the
     * longer passwords uncompared.
     */
    public function maxPasswordLength(): int
    {
        return 256;
    }

    /**
     * The longest account word compared, in letters, like an email local part
     * (64 octets, RFC 5321). A longer whole value or part is skipped, never cut,
     * so no prefix becomes a word of its own.
     * The whole email address is the exception: only maxAccountValueBytes() limits it.
     */
    public function maxAccountValueLength(): int
    {
        return 64;
    }

    /** A raw account value longer than a varchar(255) column is skipped before any normalisation work. */
    public function maxAccountValueBytes(): int
    {
        return 255;
    }

    /** Parts of one account value checked on their own, such as given name and surname. */
    public function maxAccountValueParts(): int
    {
        return 4;
    }

    /**
     * Walks the password once, keeping the positions in the word reachable so
     * far: a letter must be the next letter of the word, any other character is
     * either decoration or a substitution for that letter. O(password × word),
     * both bounded.
     *
     * @param  list<string>  $password
     * @param  list<string>  $word
     */
    private static function spells(array $password, array $word): bool
    {
        // 1 and ! stand for both i and l, the two letters they resemble.
        $substitutions = ['4' => 'a', '@' => 'a', '3' => 'e', '1' => 'il', '!' => 'il', '0' => 'o', '5' => 's', '$' => 's', '7' => 't'];
        $positions = [0];
        // Without a letter, skipping digits inside the word would match about one in eight random
        // 20-digit passwords against a four-letter name. Malformed UTF-8 gives false: digits stay decoration.
        $isWithoutLetters = preg_match('/\p{L}/u', implode('', $password)) === 0;

        foreach ($password as $character) {
            $isLetter = preg_match('/^\p{L}$/u', $character) === 1;
            $isDigitWithoutLetters = $isWithoutLetters && preg_match('/^\p{N}$/u', $character) === 1;
            $next = [];

            foreach ($positions as $position) {
                $isInsideWord = $position > 0 && $position < count($word);

                if (! $isLetter && ! ($isDigitWithoutLetters && $isInsideWord)) {
                    $next[$position] = $position;
                }

                $expected = $word[$position] ?? null;

                // An upper-case replacement for '' never contains a folded letter, so that mutant is equivalent.
                if ($expected !== null && ($character === $expected || str_contains($substitutions[$character] ?? '', $expected))) { // @pest-mutate-ignore:EmptyStringToNotEmpty
                    $next[$position + 1] = $position + 1;
                }
            }

            // A complete word may start again: repeating it adds length, not strength.
            if (isset($next[count($word)])) {
                $next[0] = 0;
            }

            $positions = $next;
        }

        return in_array(count($word), $positions, true);
    }

    /**
     * The service's words whole, and each account value whole and split into
     * its first parts, so "Ada Lovelace" rejects "Lovelace-2026" on its own.
     *
     * @return array<int, string>
     */
    private function contextWords(): array
    {
        $words = array_map(self::letters(...), $this->words);

        foreach ($this->isOwnerExplicit ? [$this->account] : [$this->account, $this->data] as $source) {
            // The username is NIST's own example; email and name identify the account just as well.
            foreach (['email', 'name', 'username'] as $field) {
                $value = data_get($source, $field);

                if (! is_string($value) || strlen($value) > $this->maxAccountValueBytes()) {
                    continue;
                }

                if ($field === 'email') {
                    // The whole address is as well known as its local part, and longer than the
                    // policy minimum. Its length is already bounded by the raw value.
                    $words[] = self::letters($value);
                }

                // Only the local part: the domain is shared by every account at that provider.
                $at = $field === 'email' ? strrpos($value, '@') : false;
                $value = $at === false ? $value : substr($value, 0, $at);
                $parts = array_slice(preg_split('/[^\p{L}]+/u', self::fold($value), -1, PREG_SPLIT_NO_EMPTY) ?: [], 0, $this->maxAccountValueParts());
                $accountWords = array_filter([self::letters($value), ...$parts], fn (string $word): bool => mb_strlen($word, 'UTF-8') <= $this->maxAccountValueLength());
                $words = [...$words, ...$accountWords];
            }
        }

        return array_filter($words, fn (string $word): bool => mb_strlen($word, 'UTF-8') >= $this->minimumWordLength());
    }

    /** Only the letters of the folded value, the form every word is compared in. */
    private static function letters(string $value): string
    {
        // preg_replace returns null only on invalid UTF-8, which then matches nothing as ''.
        return (string) preg_replace('/[^\p{L}]+/u', '', self::fold($value)); // @pest-mutate-ignore:RemoveStringCast
    }

    /**
     * NFKC first, so a precomposed "é" and "e" plus a combining accent, or a
     * full-width "Ａ" and "A", compare equal; then case folding.
     */
    private static function fold(string $value): string
    {
        // Normalizer comes from ext-intl or symfony/polyfill-intl-normalizer, which every Laravel app has through symfony/console.
        $normalized = Normalizer::normalize($value, Normalizer::FORM_KC);

        // Invalid UTF-8 cannot be normalised; it is folded as it is.
        return mb_convert_case(is_string($normalized) ? $normalized : $value, MB_CASE_FOLD, 'UTF-8');
    }
}
