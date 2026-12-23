<?php

declare(strict_types=1);

namespace Qiick\Access\Rules;

use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rules\Password;
use Illuminate\Validation\Validator as LaravelValidator;
use Normalizer;

/**
 * Counts submitted Unicode code points and checks the blocklists against
 * the password representation the Argon2id driver stores.
 *
 * @internal
 */
final class NormalizedPasswordRule extends Password
{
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

        $length = mb_strlen($value, 'UTF-8');
        $lengthFailure = match (true) {
            $length < $this->min => ['Min', $this->min],
            $this->max && $length > $this->max => ['Max', $this->max],
            default => null,
        };

        if ($lengthFailure !== null) {
            [$rule, $limit] = $lengthFailure;
            $validator = Validator::make($this->data, []);

            if ($this->validator instanceof LaravelValidator) {
                $validator->setCustomMessages($this->validator->customMessages);
                $validator->setAttributeNames($this->validator->customAttributes);
            }

            $validator->addFailure($attribute, $rule, [$limit]);
            $this->messages = $validator->errors()->all();

            return false;
        }

        // The clone keeps the configured limits available for guidance and reuse.
        $contentRule = clone $this;
        // A nonempty string stays nonempty after NFKC, and lengths cannot be negative.
        $contentRule->min = 0; // @pest-mutate-ignore:DecrementInteger,IncrementInteger
        $contentRule->max = 0;
        // Whitespace alone is no password. NFKC has turned no-break and wide
        // spaces into plain ones, which the form's own `required` did not see.
        $contentRule->required = true;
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
