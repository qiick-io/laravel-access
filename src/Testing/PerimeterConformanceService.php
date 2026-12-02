<?php

declare(strict_types=1);

namespace Qiick\Access\Testing;

use Closure;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Groups\UserGroupAssignmentRelation;
use RuntimeException;

/** Reusable production-surface parity and hidden-row observation check for product Pest suites.
 *
 * @api
 */
final class PerimeterConformanceService
{
    /**
     * Pass the actual relation used on each product user model. This check
     * inspects the relation without making a write or depending on fixture IDs.
     *
     * @param  BelongsToMany<*, *>  $groups
     */
    public function assertGuardedUserGroupRelation(BelongsToMany $groups): void
    {
        if (! $groups instanceof UserGroupAssignmentRelation || ! $groups->getRelated() instanceof UserGroup) {
            throw new RuntimeException('Use HasGuardedGroupAssignmentsTrait for the user-side group relation.');
        }
    }

    /**
     * The inventory comes from the product's production registrations.
     * Expected observations must come from the fixtures, not from another
     * adapter or the evaluator. Observation order and metadata are checked.
     *
     * @param  list<string>  $inventory
     * @param  array<string, Closure(): array<string, mixed>>  $adapters
     * @param  array<string, array<string, mixed>>  $expected
     */
    public function assertSurfaces(array $inventory, array $adapters, array $expected): void
    {
        $missingAdapters = array_diff($inventory, array_keys($adapters));
        $missingExpectations = array_diff($inventory, array_keys($expected));

        if ($inventory === [] || count(array_unique($inventory)) !== count($inventory)
            || $missingAdapters !== [] || $missingExpectations !== []
            || array_diff(array_keys($adapters), $inventory) !== [] || array_diff(array_keys($expected), $inventory) !== []) {
            throw new RuntimeException('The perimeter conformance inventory and fixtures must cover the same entry points.');
        }

        foreach ($inventory as $surface) {
            if ($expected[$surface] !== $adapters[$surface]()) {
                throw new RuntimeException("Unexpected perimeter observation on {$surface}.");
            }
        }
    }

    /**
     * Check both before and after a hidden-only corpus change. Product
     * adapters expose raw response IDs, rank, counts, cursors and fields as
     * applicable so a hidden row can never affect the observation.
     *
     * @param  list<string>  $inventory
     * @param  array<string, Closure(): array<string, mixed>>  $adapters
     * @param  array<string, array<string, mixed>>  $expected
     * @param  Closure(): void  $changeHiddenRows
     */
    public function assertHiddenRowsAreUnobservable(array $inventory, array $adapters, array $expected, Closure $changeHiddenRows): void
    {
        $this->assertSurfaces($inventory, $adapters, $expected);
        $changeHiddenRows();
        $this->assertSurfaces($inventory, $adapters, $expected);
    }
}
