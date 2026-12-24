<?php

declare(strict_types=1);

namespace Qiick\Access\Laravel;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Qiick\Access\Contracts\GroupRoleWriteSourceContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Groups\GroupRoleBoundaryService;

/**
 * Group roles from the fixed package tables (user_groups / pivots). Soft-deleted
 * groups contribute nothing (C7). Memberships grant roles from their start
 * instant up to their expiry instant. The package fixes the
 * table names.
 *
 * Applies instance groups always, organisation groups when
 * {@see TeamContextContract::currentId()} matches `organisation_id`, and legacy
 * unscoped rows (`is_instance = false`, `organisation_id` null) for products
 * that do not use organisations (externa 1.x). Super-admin elevation through
 * groups uses only {@see instanceRoleIdsFor()} (is_instance groups).
 *
 * Memberships belong to one model: user_group_user.user_id points at its
 * table. Only instances of exactly that class (`access.group_member_model`,
 * default `auth.providers.users.model`) on the default connection get group
 * roles; another guard's principal sharing an identifier, a subclass, a user
 * of another connection or a non-Eloquent user gets none.
 *
 * Resolves the connection per call so a singleton binding stays Octane-safe.
 *
 * @api
 */
final class EloquentGroupRoleSource implements GroupRoleWriteSourceContract
{
    public function __construct(
        private readonly DatabaseManager $database,
        private readonly TeamContextContract $teamContext,
        private readonly ConfigRepository $config,
    ) {}

    /** Set only inside withLockingReads(): role lookups take FOR UPDATE. */
    private bool $isLockingReads = false;

    /**
     * Runs `$read` with every role lookup as a locking (current) read of the
     * membership, its group (soft-delete state included) and the group's
     * roles, for SuperAdminGuard's recount.
     *
     * @template TResult
     *
     * @param  Closure(): TResult  $read
     * @return TResult
     */
    public function withLockingReads(Closure $read): mixed
    {
        $this->isLockingReads = true;

        try {
            return $read();
        } finally {
            $this->isLockingReads = false;
        }
    }

    /**
     * @return list<int|string>
     */
    public function roleIdsFor(Authenticatable $user): array
    {
        return $this->pluckRoleIds($user, $this->constrainCurrentGroups(...));
    }

    private function constrainCurrentGroups(Builder $query): void
    {
        $teamId = $this->teamContext->currentId();

        $query->where(function (Builder $scope) use ($teamId): void {
            $scope->where('user_groups.is_instance', true)
                ->orWhere(function (Builder $legacy): void {
                    $legacy->where('user_groups.is_instance', false)
                        ->whereNull('user_groups.organisation_id');
                });

            if ($teamId !== null) {
                GroupRoleBoundaryService::orWhereOrganisation($scope, 'user_groups.organisation_id', $teamId);
            }
        });
    }

    /**
     * Shares the single-subject SQL boundaries. Include every membership's
     * next transition because even a different team's new grant can withhold
     * an otherwise exclusive instance super-admin bypass.
     *
     * @param  array<int|string, Model&Authenticatable>  $users
     * @return array{current: array<int|string, list<int|string>>, instance: array<int|string, list<int|string>>, all: array<int|string, list<int|string>>, transitions: array<int|string, string>}
     *
     * @internal
     */
    public function batchRoleIds(array $users, string $instant): array
    {
        $connectionName = $this->database->getDefaultConnection();
        $memberIds = [];

        foreach ($users as $user) {
            if ($this->isGroupMember($user, $connectionName)) {
                $memberIds[] = $user->getAuthIdentifier();
            }
        }

        $result = ['current' => [], 'instance' => [], 'all' => [], 'transitions' => []];

        if ($memberIds === []) {
            return $result;
        }

        $query = $this->roleQuery($connectionName)?->whereIn('user_group_user.user_id', $memberIds);

        if ($query === null) {
            return $result;
        }

        self::constrainEffectiveWindow($query, $instant);

        foreach ([
            'current' => $this->constrainCurrentGroups(...),
            'instance' => self::whereInstanceGroup(...),
            'all' => static function (Builder $query): void {},
        ] as $boundary => $constrain) {
            $roles = (clone $query)->tap($constrain)->distinct()->get(['user_group_user.user_id', 'user_group_role.role_id']);

            foreach ($roles as $role) {
                if ((is_int($role->user_id) || is_string($role->user_id)) && (is_int($role->role_id) || is_string($role->role_id))) {
                    $result[$boundary][$role->user_id][] = $role->role_id;
                }
            }
        }

        $transitions = $this->database->connection($connectionName)->table('user_group_user')
            ->whereIn('user_id', $memberIds)->groupBy('user_id')
            ->select('user_id')
            ->selectRaw('min(case when starts_at > ? then starts_at end) as next_start', [$instant])
            ->selectRaw('min(case when expires_at > ? then expires_at end) as next_expiry', [$instant])
            ->get();

        foreach ($transitions as $transition) {
            $userId = $transition->user_id;

            if (! is_int($userId) && ! is_string($userId)) {
                continue;
            }

            $boundaries = array_filter([$transition->next_start, $transition->next_expiry], is_string(...));

            if ($boundaries !== []) {
                $result['transitions'][$userId] = min($boundaries);
            }
        }

        return $result;
    }

    /**
     * @return list<int|string>
     */
    public function instanceRoleIdsFor(Authenticatable $user): array
    {
        return $this->pluckRoleIds($user, self::whereInstanceGroup(...));
    }

    /**
     * Finds future instance grants so an actor cannot schedule a super-admin
     * promotion that they would be barred from making immediately.
     *
     * @return list<int|string>
     */
    public function scheduledInstanceRoleIdsFor(Authenticatable $user): array
    {
        return $this->pluckRoleIds($user, self::whereInstanceGroup(...), self::whereScheduledMembership(...));
    }

    /**
     * Pending roles in every organisation matter when checking write exclusivity.
     *
     * @return list<int|string>
     */
    public function scheduledRoleIdsFor(Authenticatable $user): array
    {
        return $this->pluckRoleIds($user, static function (Builder $query): void {}, self::whereScheduledMembership(...));
    }

    /**
     * Every live group of the user, in every organisation.
     *
     * @return list<int|string>
     */
    public function allRoleIdsFor(Authenticatable $user): array
    {
        return $this->pluckRoleIds($user, static function (Builder $query): void {});
    }

    /**
     * Uses the same instant for both ends of a membership's effective window.
     *
     * @internal
     */
    public static function whereEffectiveMembership(Builder $query): void
    {
        self::constrainEffectiveWindow($query, now('UTC'));
    }

    private static function constrainEffectiveWindow(Builder $query, \DateTimeInterface|string $instant): void
    {
        $query->where(function (Builder $starts) use ($instant): void {
            $starts->whereNull('user_group_user.starts_at')
                ->orWhere('user_group_user.starts_at', '<=', $instant);
        })->where(function (Builder $expires) use ($instant): void {
            $expires->whereNull('user_group_user.expires_at')
                ->orWhere('user_group_user.expires_at', '>', $instant);
        });
    }

    private static function whereScheduledMembership(Builder $query): void
    {
        $query->where('user_group_user.starts_at', '>', now('UTC'))
            ->where(function (Builder $expires): void {
                $expires->whereNull('user_group_user.expires_at')
                    ->orWhereColumn('user_group_user.expires_at', '>', 'user_group_user.starts_at');
            });
    }

    /**
     * A superset of possible instance holders. Include scheduled memberships so
     * a start time crossing the recount cannot hide a valid candidate.
     *
     * @param  list<mixed>  $roleIds
     * @return list<mixed>
     *
     * @internal
     */
    public function possibleInstanceHolders(Authenticatable $user, array $roleIds, bool $shouldLock): array
    {
        $connectionName = $this->database->getDefaultConnection();

        if ($roleIds === [] || ! $this->isGroupMember($user, $connectionName)) {
            return [];
        }

        $members = $this->database->connection($connectionName)->table('user_group_user')
            ->join('user_groups', 'user_groups.id', '=', 'user_group_user.user_group_id')
            ->join('user_group_role', 'user_group_role.user_group_id', '=', 'user_groups.id')
            ->where('user_groups.is_instance', true)->whereNull('user_groups.deleted_at')
            ->whereIn('user_group_role.role_id', $roleIds)
            ->tap(static fn (Builder $query): Builder => $shouldLock ? $query->lockForUpdate() : $query)->pluck('user_group_user.user_id');

        return array_values($members->all());
    }

    private static function whereInstanceGroup(Builder $query): void
    {
        $query->where('user_groups.is_instance', true);
    }

    /**
     * @param  Closure(Builder): void  $constrainGroups
     * @param  (Closure(Builder): void)|null  $constrainMembership
     * @return list<int|string>
     */
    private function pluckRoleIds(Authenticatable $user, Closure $constrainGroups, ?Closure $constrainMembership = null): array
    {
        $groupConnectionName = $this->database->getDefaultConnection();

        if (! $this->isGroupMember($user, $groupConnectionName)) {
            return [];
        }

        $query = $this->roleQuery($groupConnectionName);

        if ($query === null) {
            return [];
        }

        $query->where('user_group_user.user_id', $user->getAuthIdentifier())
            ->tap($constrainMembership ?? self::whereEffectiveMembership(...));
        $constrainGroups($query);

        // PostgreSQL refuses FOR UPDATE with DISTINCT; the locking caller only
        // looks names up by these ids, where a duplicate changes nothing.
        $roleIds = ($this->isLockingReads ? $query->lockForUpdate() : $query->distinct())
            ->orderBy('user_group_role.role_id')
            ->pluck('user_group_role.role_id')
            ->all();

        $normalized = [];

        foreach ($roleIds as $roleId) {
            if (is_int($roleId) || is_string($roleId)) {
                $normalized[] = $roleId;
            }
        }

        return $normalized;
    }

    private function roleQuery(string $connectionName): ?Builder
    {
        $query = $this->database->connection($connectionName)
            ->table('user_group_user')
            ->join(
                'user_groups',
                'user_groups.id',
                '=',
                'user_group_user.user_group_id',
            )
            ->join(
                'user_group_role',
                'user_group_role.user_group_id',
                '=',
                'user_groups.id',
            )
            ->whereNull('user_groups.deleted_at');

        if ($this->config->get('permission.teams') === true) {
            $roleClass = $this->config->get('permission.models.role');
            $teamColumn = $this->config->get('permission.column_names.team_foreign_key', 'team_id');

            if (! is_string($roleClass) || ! is_a($roleClass, Model::class, true) || ! is_string($teamColumn)) {
                return null;
            }

            $role = new $roleClass;
            $query->join($role->getTable(), $role->getQualifiedKeyName(), '=', 'user_group_role.role_id');
            GroupRoleBoundaryService::restrict($query, $role->qualifyColumn($teamColumn));
        }

        return $query;
    }

    /**
     * Locks the user's memberships with a locking read, so SuperAdminGuard's
     * recount waits for a membership change in flight and then sees it, even
     * where a plain read would use an older snapshot. Only a member on the
     * group tables' connection has memberships, so the lock is taken in the
     * transaction that recounts.
     */
    public function lockMembershipsOf(Authenticatable $user): void
    {
        $groupConnectionName = $this->database->getDefaultConnection();

        if (! $this->isGroupMember($user, $groupConnectionName)) {
            return;
        }

        $this->database->connection($groupConnectionName)->table('user_group_user')
            ->where('user_id', $user->getAuthIdentifier())->lockForUpdate()->get();
    }

    /**
     * user_group_user.user_id holds ids of the member model's table on the
     * group tables' connection (the default one). Membership counts only for
     * exactly that class (an STI product configures the subclass) on exactly
     * that connection name, compared as declared, never by resolving where
     * it points: the boot checks make a loaded model's name its connection's
     * key, and docs/adoption.md makes that connection one dataset. A
     * non-Eloquent user carries no connection, so it gets nothing.
     *
     * @param  string  $groupConnectionName  the connection the group tables are read from
     */
    private function isGroupMember(Authenticatable $user, string $groupConnectionName): bool
    {
        $memberModel = $this->config->get('access.group_member_model')
            ?? $this->config->get('auth.providers.users.model');

        if (! $user instanceof Model || $user::class !== $memberModel) {
            return false;
        }

        $member = new $memberModel;

        return $user->getTable() === $member->getTable()
            && ($user->getConnectionName() ?? $groupConnectionName) === $groupConnectionName
            && ($member->getConnectionName() ?? $groupConnectionName) === $groupConnectionName;
    }
}
