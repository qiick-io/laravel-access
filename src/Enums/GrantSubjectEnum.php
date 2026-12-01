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
        return [
            self::Principal->value => 'principal_id',
            self::Group->value => 'user_group_id',
            self::Role->value => 'role_id',
            self::Audience->value => 'audience',
        ][$this->value];
    }
}
