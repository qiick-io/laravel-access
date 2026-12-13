<?php

declare(strict_types=1);

namespace Qiick\Access\Rules;

use Illuminate\Support\Arr;
use Illuminate\Validation\Rules\Password;
use Normalizer;

/**
 * Applies Laravel's length, blocklist and breach checks to the password
 * representation the Argon2id driver stores.
 *
 * @internal
 */
final class NormalizedPasswordRule extends Password
{
    /**
     * Normalises only the inner password check. Outer rules and account
     * context keep the original submitted fields.
     *
     * @param  string  $attribute
     * @param  mixed  $value
     */
    public function passes($attribute, $value): bool
    {
        if (! is_string($value)) {
            return parent::passes($attribute, $value);
        }

        // Laravel's inner string rule rejects false when the input is malformed UTF-8.
        $normalized = Normalizer::normalize($value, Normalizer::FORM_KC);
        Arr::set($this->data, $attribute, $normalized);

        return parent::passes($attribute, $normalized);
    }
}
