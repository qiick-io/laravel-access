<?php

declare(strict_types=1);

namespace Qiick\Access\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Qiick\Access\RecordIdParserService;

/**
 * Validates one record ID with `RecordIdParserService`, so a FormRequest
 * accepts exactly the values the parser reads: `['ids.*' => [RecordIdRule::integer()]]`
 * or `['group_id' => [RecordIdRule::uuid()]]`.
 *
 * The rule is implicit: an empty or blank string fails here instead of being
 * skipped as Laravel skips it for other rules. Add `sometimes` for an
 * optional field.
 *
 * @api
 */
final class RecordIdRule implements ValidationRule
{
    /** Laravel runs implicit rules on empty values too. */
    public readonly bool $implicit;

    private function __construct(private readonly bool $isUuid)
    {
        $this->implicit = true;
    }

    public static function integer(): self
    {
        return new self(false);
    }

    public static function uuid(): self
    {
        return new self(true);
    }

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if ($this->isUuid) {
            if (RecordIdParserService::uuid($value) === null) {
                $fail('access::record_ids.uuid')->translate();
            }

            return;
        }

        if (RecordIdParserService::integer($value) === null) {
            $fail('access::record_ids.integer')->translate();
        }
    }
}
