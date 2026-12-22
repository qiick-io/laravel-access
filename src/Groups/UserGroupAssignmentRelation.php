<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Closure;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Support\Collection;
use LogicException;
use Qiick\Access\EffectivePermissionResolver;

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
    /** @param array<array-key, mixed> $record
     * @return array<array-key, mixed>
     */
    protected function addTimestampsToAttachment(array $record, $exists = false): array
    {
        $fresh = now('UTC')->format($this->getParent()->getDateFormat());

        if (! $exists && $this->hasPivotColumn($this->createdAt())) {
            $record[$this->createdAt()] = $fresh;
        }

        if ($this->hasPivotColumn($this->updatedAt())) {
            $record[$this->updatedAt()] = $fresh;
        }

        return $record;
    }

    /** @param array<array-key, mixed> $attributes
     * @return array<array-key, mixed>
     */
    protected function castAttributes($attributes): array
    {
        // The bulk pivot path bypasses Eloquent date casts. Use the same
        // format as the guarded pivot for dates supplied on that path.
        $dateColumns = array_flip(['starts_at', 'expires_at', $this->createdAt(), $this->updatedAt()]);

        foreach (array_intersect_key($attributes, $dateColumns) as $column => $value) {
            $attributes[$column] = (new UserGroupAssignmentPivot)
                ->setDateFormat($this->getParent()->getDateFormat())->fromDateTime($value);
        }

        return parent::castAttributes($attributes);
    }

    /** Protect direct saves of team-scoped role pivots even without resource grants. */
    public function withGuardedPivot(): static
    {
        if (config('access.resource_grants.enabled') === true || GroupRoleBoundaryService::appliesTo($this->table)) {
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
        $this->withRoleBoundaryWrite(function () use ($ids, $attributes, $touch): void {
            $this->assertRoleAssignmentsAreAllowed($ids, $attributes);
            parent::attach($ids, $attributes, $touch);
        });
    }

    public function detach($ids = null, $touch = true): int
    {
        $this->assertWriteIsHeld();

        try {
            return parent::detach($ids, $touch);
        } finally {
            $this->flushPermissionFacts();
        }
    }

    /**
     * @param  Collection<array-key, mixed>|Model|array<array-key, mixed>|int|string  $ids
     * @return array{attached: array<array-key, mixed>, detached: array<array-key, mixed>, updated: array<array-key, mixed>}
     */
    public function sync($ids, $detaching = true): array
    {
        $this->assertWriteIsHeld();

        return $this->withRoleBoundaryWrite(function () use ($ids, $detaching): array {
            // Check the whole target set before Laravel detaches omitted roles.
            $this->assertRoleAssignmentsAreAllowed($ids);

            return parent::sync($ids, $detaching);
        });
    }

    /** @return array<array-key, mixed> */
    public function toggle($ids, $touch = true): array
    {
        // Laravel detaches first. Roll back those removals if an attachment fails.
        return $this->withRoleBoundaryWrite(fn (): array => parent::toggle($ids, $touch));
    }

    /** @param array<array-key, mixed> $attributes */
    public function updateExistingPivot($id, array $attributes, $touch = true): int
    {
        $this->assertWriteIsHeld();

        return $this->withRoleBoundaryWrite(function () use ($id, $attributes, $touch): int {
            $this->assertRoleAssignmentsAreAllowed($id, $attributes);

            return parent::updateExistingPivot($id, $attributes, $touch);
        });
    }

    /**
     * Holds the role boundary across validation and mutation and preserves
     * batch atomicity when Laravel writes through individual pivot models.
     *
     * @template TResult
     *
     * @param  Closure(): TResult  $write
     * @return TResult
     */
    private function withRoleBoundaryWrite(Closure $write): mixed
    {
        try {
            return GroupRoleBoundaryService::appliesTo($this->table)
                ? $this->getParent()->getConnection()->transaction($write)
                : $write();
        } finally {
            $this->flushPermissionFacts();
        }
    }

    /** Bulk pivot paths emit no Eloquent events. */
    private function flushPermissionFacts(): void
    {
        if (app()->resolved(EffectivePermissionResolver::class)) {
            app(EffectivePermissionResolver::class)->flush();
        }
    }

    /**
     * Laravel merges pivot values into the attachment, so validate the keys
     * as well as the requested roles before any batch write begins.
     *
     * @param  array<array-key, mixed>  $attributes
     */
    private function assertRoleAssignmentsAreAllowed(mixed $ids, array $attributes = []): void
    {
        if (! GroupRoleBoundaryService::appliesTo($this->table)) {
            return;
        }

        $roleIds = [];
        $pivotValues = array_column($this->pivotValues, 'value', 'column');

        foreach ($this->parseIds($ids) as $key => $value) {
            $values = is_array($value) ? $value + $attributes + $pivotValues : $attributes + $pivotValues;

            if (array_key_exists('role_id', $values) || array_key_exists('user_group_id', $values)) {
                throw new LogicException('Group role pivot attributes cannot replace the assignment keys.');
            }

            $roleIds[] = is_array($value) ? $key : $value;
        }

        GroupRoleBoundaryService::assertAssignable($this->getParent(), $this->getRelated(), $roleIds);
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
