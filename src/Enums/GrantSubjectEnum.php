<?php

declare(strict_types=1);

namespace Qiick\Access\Enums;

/** A resource grant's one live subject category.
 *
 * @api
 */
enum GrantSubjectEnum: string
{
    case Principal = 'principal';
    case Group = 'group';
    case Role = 'role';
    case Audience = 'audience';

    /**
     * The storage witness corresponding to this category.
     *
     * @internal
     */
    public function column(): string
    {
        return match ($this) {
            self::Principal => 'principal_id',
            self::Group => 'user_group_id',
            self::Role => 'role_id',
            self::Audience => 'audience',
        };
    }
}
