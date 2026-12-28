<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use InvalidArgumentException;
use Qiick\Access\Data\ResourceTypeData;
use stdClass;

/**
 * Verifies that a persisted grant and its materialized predicate agree.
 *
 * @api
 */
final readonly class ResourceGrantIntegrityService
{
    /** @internal Resolve the service from the container. */
    public function __construct(private ResourceGrantTermsService $terms) {}

    /**
     * Compare the digest, count and ordered term rows captured on the same connection.
     * The SQL grant_id column is optional. Invalid constraints or operands fail closed.
     *
     * @param  array<string, mixed>  $constraints
     * @param  list<array<string, mixed>|stdClass>  $storedTerms
     */
    public function matchesStoredTerms(?ResourceTypeData $resource, array $constraints, string $storedDigest, int $storedTermCount, array $storedTerms): bool
    {
        try {
            $encoded = $this->terms->encode($resource, $constraints);

            return hash_equals($storedDigest, ResourceGrantTermsService::digest($encoded['canonical']))
                && $storedTermCount === count($encoded['terms'])
                && array_map(self::normalizeTerm(...), $storedTerms) === array_map(self::normalizeTerm(...), $encoded['terms']);
        } catch (InvalidArgumentException|\JsonException) {
            return false;
        }
    }

    /** @param array<string, mixed>|stdClass $term
     * @return array<array-key, string|null>
     */
    private static function normalizeTerm(array|stdClass $term): array
    {
        $columns = (array) $term;
        unset($columns['grant_id']);
        ksort($columns);

        return array_map(static fn (mixed $value): ?string => match (true) {
            $value === null => null,
            $value === false => '0',
            is_scalar($value) => (string) $value,
            default => throw new InvalidArgumentException('A stored grant term contains a non-scalar operand.'),
        }, $columns);
    }
}
