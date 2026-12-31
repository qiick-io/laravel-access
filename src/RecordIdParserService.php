<?php

declare(strict_types=1);

namespace Qiick\Access;

use Illuminate\Validation\ValidationException;

/**
 * Reads record IDs from request input, so an authorization check and the
 * write after it always see the same IDs. PHP and Laravel coerce `true`,
 * `1.0`, `" 1"`, `"01"` and `"1e0"` to integers; each of them would let a
 * check parse a value one way and the write another, so every such value is
 * refused instead of converted.
 *
 * Integer IDs: a positive `int`, or a string of decimal digits without sign,
 * padding or leading zero within the `int` range. UUID IDs: the canonical
 * lowercase 8-4-4-4-12 form. Everything else is refused: booleans, floats
 * (also whole-valued ones), arrays, null and empty strings.
 *
 * @api
 */
final class RecordIdParserService
{
    private const string INTEGER_PATTERN = '/\A[1-9][0-9]*\z/';

    private const string UUID_PATTERN = '/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/';

    /** The integer ID, or null when the value is not one. */
    public static function integer(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value > 0 ? $value : null;
        }

        if (! is_string($value) || preg_match(self::INTEGER_PATTERN, $value) !== 1) {
            return null;
        }

        // The pattern leaves only the range to check: false above PHP_INT_MAX.
        $id = filter_var($value, FILTER_VALIDATE_INT);

        return is_int($id) ? $id : null;
    }

    /** The UUID, or null when the value is not a canonical lowercase UUID. */
    public static function uuid(mixed $value): ?string
    {
        return is_string($value) && preg_match(self::UUID_PATTERN, $value) === 1 ? $value : null;
    }

    /**
     * The integer IDs of a submitted list, in order.
     *
     * @return list<int>
     *
     * @throws ValidationException naming the field when it is not a list, else its first entry that is not an ID
     */
    public static function integerList(mixed $values, string $field): array
    {
        return self::parseList($values, $field, self::integer(...), 'access::record_ids.integer');
    }

    /**
     * The UUIDs of a submitted list, in order.
     *
     * @return list<string>
     *
     * @throws ValidationException naming the field when it is not a list, else its first entry that is not an ID
     */
    public static function uuidList(mixed $values, string $field): array
    {
        return self::parseList($values, $field, self::uuid(...), 'access::record_ids.uuid');
    }

    /**
     * @template TId of int|string
     *
     * @param  callable(mixed): (TId|null)  $parse
     * @return list<TId>
     */
    private static function parseList(mixed $values, string $field, callable $parse, string $message): array
    {
        // A keyed array would be renumbered silently, so only a list is read.
        if (! is_array($values) || ! array_is_list($values)) {
            throw ValidationException::withMessages([$field => __('access::record_ids.list', ['attribute' => $field])]);
        }

        $ids = [];

        foreach ($values as $key => $value) {
            $attribute = "{$field}.{$key}";
            $ids[] = $parse($value)
                ?? throw ValidationException::withMessages([$attribute => __($message, ['attribute' => $attribute])]);
        }

        return $ids;
    }
}
