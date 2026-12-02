<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

/**
 * Gives product user models the reverse group relation without permitting
 * assignment writes outside the group action when resource grants are enabled.
 *
 * @phpstan-require-extends Model
 *
 * @api
 */
trait HasGuardedGroupAssignmentsTrait
{
    /** @return BelongsToMany<UserGroup, $this> */
    public function groups(): BelongsToMany
    {
        return $this->guardedGroups(UserGroup::class);
    }

    /**
     * Product models can supply a group subclass in their groups() method.
     *
     * @template TGroup of UserGroup
     *
     * @param  class-string<TGroup>  $groupClass
     * @return BelongsToMany<TGroup, $this>
     */
    protected function guardedGroups(string $groupClass): BelongsToMany
    {
        $group = $this->newRelatedInstance($groupClass);

        return (new UserGroupAssignmentRelation($group->newQuery(), $this, 'user_group_user', 'user_id', 'user_group_id', $this->getKeyName(), $group->getKeyName(), 'groups'))
            ->withMembershipDetails();
    }
}
