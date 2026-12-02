<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Support\Collection;
use LogicException;

/**
 * Group membership and role relationships stay readable. Their pivot
 * mutators share the exact group and transaction checked by the write action.
 * Reverse relations have no locked group and refuse pivot writes when protection is enabled.
 *
 * @template TRelated of Model
 * @template TParent of Model
 *
 * @extends BelongsToMany<TRelated, TParent>
 *
 * @internal
 */
final class UserGroupAssignmentRelation extends BelongsToMany
{
    /** Keep Laravel's bulk pivot behavior for products without resource grants. */
    public function withGuardedPivot(): static
    {
        if (config('access.resource_grants.enabled') === true) {
            $this->using(UserGroupAssignmentPivot::class);
        }

        return $this;
    }

    /** Keep the same membership metadata on both sides of the pivot. */
    public function withMembershipDetails(): static
    {
        return $this->withPivot('starts_at', 'expires_at', 'source', 'granted_by')->withTimestamps();
    }

    /** @param array<array-key, mixed> $attributes */
    public function attach($ids, array $attributes = [], $touch = true): void
    {
        $this->assertWriteIsHeld();
        parent::attach($ids, $attributes, $touch);
    }

    public function detach($ids = null, $touch = true): int
    {
        $this->assertWriteIsHeld();

        return parent::detach($ids, $touch);
    }

    /**
     * @param  Collection<array-key, mixed>|Model|array<array-key, mixed>|int|string  $ids
     * @return array{attached: array<array-key, mixed>, detached: array<array-key, mixed>, updated: array<array-key, mixed>}
     */
    public function sync($ids, $detaching = true): array
    {
        $this->assertWriteIsHeld();

        return parent::sync($ids, $detaching);
    }

    /** @param array<array-key, mixed> $attributes */
    public function updateExistingPivot($id, array $attributes, $touch = true): int
    {
        $this->assertWriteIsHeld();

        return parent::updateExistingPivot($id, $attributes, $touch);
    }

    private function assertWriteIsHeld(): void
    {
        self::assertAssignmentWriteIsHeld($this->getParent());
    }

    /** The relation and its pivot model use the same transaction owner. */
    public static function assertAssignmentWriteIsHeld(?Model $parent): void
    {
        if ($parent instanceof UserGroup) {
            $parent->assertResourceWriteIsHeld();
        } elseif (config('access.resource_grants.enabled') === true) {
            throw new LogicException('Use WriteResourceGroupAction to change a user’s group assignments.');
        }
    }
}
