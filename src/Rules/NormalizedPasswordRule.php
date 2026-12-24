<?php

declare(strict_types=1);

namespace Qiick\Access\Rules;

use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rules\Password;
use Illuminate\Validation\Validator as LaravelValidator;
use Normalizer;

/**
 * Counts submitted Unicode code points, only the visible ones towards the
 * minimum, and checks the blocklists against the password representation the
 * Argon2id driver stores.
 *
 * @internal
 */
final class NormalizedPasswordRule extends Password
{
    /**
     * Characters that show nothing and take no typing effort: controls, format
     * characters (zero-width, soft hyphen, joiners), fillers, variation
     * selectors and the blank braille pattern. Spaces are typed, so they count.
     */
    private const string INVISIBLE_CHARACTERS = '/[\p{Cc}\p{Cf}\x{034F}\x{115F}\x{1160}\x{17B4}\x{17B5}\x{180B}-\x{180F}\x{2800}\x{3164}\x{FE00}-\x{FE0F}\x{FFA0}\x{E0100}-\x{E01EF}]+/u';

    /**
     * NFKC can expand or compose characters. Measure length before that
     * transformation and keep Laravel's length messages and custom attributes.
     *
     * @param  string  $attribute
     * @param  mixed  $value
     */
    public function passes($attribute, #[\SensitiveParameter] $value): bool
    {
        if (! is_string($value)) {
            return parent::passes($attribute, $value);
        }

        // Invisible characters are allowed but add no length. preg_replace returns null on
        // malformed UTF-8, which the content rules below refuse.
        $visible = preg_replace(self::INVISIBLE_CHARACTERS, '', $value) ?? $value;
        $failure = match (true) {
            mb_strlen($visible, 'UTF-8') < $this->min => ['Min', [$this->min]],
            $this->max && mb_strlen($value, 'UTF-8') > $this->max => ['Max', [$this->max]],
            // Spaces alone are no password, also no-break and wide ones, which the form's own `required` does not see.
            preg_match('/^\p{Z}*$/u', $visible) === 1 => ['Required', []],
            default => null,
        };

        if ($failure !== null) {
            [$rule, $parameters] = $failure;
            $validator = Validator::make($this->data, []);

            if ($this->validator instanceof LaravelValidator) {
                $validator->setCustomMessages($this->validator->customMessages);
                $validator->setAttributeNames($this->validator->customAttributes);
            }

            $validator->addFailure($attribute, $rule, $parameters);
            $this->messages = $validator->errors()->all();

            return false;
        }

        // The clone keeps the configured limits available for guidance and reuse.
        $contentRule = clone $this;
        // A nonempty string stays nonempty after NFKC, and lengths cannot be negative.
        $contentRule->min = 0; // @pest-mutate-ignore:DecrementInteger,IncrementInteger
        $contentRule->max = 0;
        $isValid = $contentRule->passesNormalized($attribute, $value);
        $this->messages = $contentRule->messages;

        return $isValid;
    }

    /** Laravel checks the normalised password here and retains the other submitted fields. */
    private function passesNormalized(string $attribute, #[\SensitiveParameter] string $value): bool
    {
        // Laravel's inner string rule rejects false when the input is malformed UTF-8.
        $normalized = Normalizer::normalize($value, Normalizer::FORM_KC);
        Arr::set($this->data, $attribute, $normalized);

        return parent::passes($attribute, $normalized);
    }
}
