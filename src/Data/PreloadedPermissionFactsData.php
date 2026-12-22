<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

/** Request-local facts for one subject in the team where they were loaded.
 *
 * @internal
 */
final readonly class PreloadedPermissionFactsData
{
    /**
     * @param  list<string>  $assignedPermissions
     * @param  list<string>  $roleNames
     * @param  list<string>  $roleIds
     */
    public function __construct(
        public array $assignedPermissions,
        public array $roleNames,
        public array $roleIds,
        public bool $hasSuperAdminRole,
        public bool $hasOtherRoles,
        public string $loadedAt,
        public ?string $changesAt,
    ) {}

    /** A membership can start or expire while the caller walks the list. */
    public function isCurrentAt(string $instant): bool
    {
        return $instant >= $this->loadedAt && ($this->changesAt === null || $instant < $this->changesAt);
    }
}
