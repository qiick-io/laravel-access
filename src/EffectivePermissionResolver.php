<?php

declare(strict_types=1);

namespace Qiick\Access;

use Closure;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\MorphToMany;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\GroupRoleWriteSourceContract;
use Qiick\Access\Contracts\ListsAllGroupRolesContract;
use Qiick\Access\Contracts\PermissionVocabularyContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Events\SuperAdminBypassWithheldEvent;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
use Spatie\Permission\PermissionRegistrar;

/**
 * Resolves effective roles and permissions from direct Spatie assignments and
 * active group roles. Process-local cache keyed by user type,
 * identifier and team; scoped per request/job so a missed clear cannot outlive
 * one unit of work.
 *
 * Super-admin is resolved without the Spatie team filter (C30). Effective
 * group roles are scoped to the current team and global role definitions.
 *
 * @api
 */
final class EffectivePermissionResolver
{
    /**
     * Keyed by principal type, then identifier, then exact class, then team.
     * The type is part of the key: two Authenticatable models (a web user and
     * another guard's principal) can share an identifier and must never share
     * permissions. The class too: a group source may admit one class only, so
     * morph siblings never share a group grant; forget() drops every class of
     * the principal at once, so a role event on one still clears the other.
     *
     * @var array<string, array<string, array<class-string, array<string, array{permissions: list<string>, assigned_permissions: list<string>, role_names: list<string>, role_ids: list<string>}>>>>
     */
    private array $cache = [];

    /**
     * Super-admin verdicts by principal type, identifier, then exact class.
     * No team key: the verdict is instance-level (C30), so one read serves
     * every team.
     *
     * @var array<string, array<string, array<class-string, bool>>>
     */
    private array $superAdminVerdicts = [];

    /**
     * Subjects already reported by SuperAdminBypassWithheldEvent in this
     * scope. Not cleared by forget() or flush(): a fresh read must not
     * report the same subject again.
     *
     * @var array<string, array<string, array<class-string, bool>>>
     */
    private array $withheldReported = [];

    /**
     * Set only inside withLockingReads(): every read of a super-admin
     * verdict takes FOR UPDATE, so it returns the latest committed rows.
     */
    private bool $isLockingReads = false;

    public function __construct(
        private readonly RoleCatalogContract $roleCatalog,
        private readonly GroupRoleSourceContract $groupRoles,
        private readonly PermissionVocabularyContract $vocabulary,
        private readonly TeamContextContract $teamContext,
        private readonly PermissionRegistrar $registrar,
    ) {}

    /**
     * @return list<string>
     */
    public function roleNamesFor(Authenticatable $user): array
    {
        return $this->resolve($user)['role_names'];
    }

    /**
     * @return list<string>
     */
    public function effectiveRoleIds(Authenticatable $user): array
    {
        return $this->resolve($user)['role_ids'];
    }

    /**
     * Super-admin authority for the current actor, for use in product policies.
     * A verified credential never inherits this authority from its owner.
     * A bound user must match the policy's actor, as it must for Gate::before.
     *
     * @api
     */
    public function isActorSuperAdmin(?Authenticatable $actor): bool
    {
        if ($actor === null) {
            return false;
        }

        $context = app(ActorResolverContract::class)->current();

        return ! $context->isApiActor()
            && ($context->user === null || $this->isSamePrincipal($context->user, $actor))
            && $this->isSuperAdmin($actor);
    }

    /**
     * Super-admin is instance-level: the role assignment counts in whichever
     * team it was made, so a zero-organisation admin still matches (C30).
     * Only a global role (no team id on the role) counts: a team-local role
     * named super-admin, which an organisation admin may be able to create,
     * never mints an instance super-admin. Direct and instance-group roles.
     * Use isActorSuperAdmin() when deciding the current actor's authority.
     *
     * Fail-closed (decision 2026-11-26, Excubia #474): super-admin stands
     * alone, so a holder who also has another role in any team, directly or
     * through a live group, gets no super-admin authority, only the other
     * roles' permissions. SuperAdminBypassWithheldEvent reports it.
     */
    public function isSuperAdmin(Authenticatable $user): bool
    {
        $principalType = $this->principalType($user);
        $identifier = $this->identifierKey($user);

        if ($identifier === null) {
            return false;
        }

        if (isset($this->superAdminVerdicts[$principalType][$identifier][$user::class])) {
            return $this->superAdminVerdicts[$principalType][$identifier][$user::class];
        }

        $holdsRole = $this->holdsSuperAdminRole($user);
        $isWithheld = $holdsRole && $this->holdsOtherRoles($user);
        // Stored before the event, so a listener that checks the user again
        // reads the verdict instead of dispatching once more.
        $this->superAdminVerdicts[$principalType][$identifier][$user::class] = $holdsRole && ! $isWithheld;

        if ($isWithheld && ! ($this->withheldReported[$principalType][$identifier][$user::class] ?? false)) {
            $this->withheldReported[$principalType][$identifier][$user::class] = true;
            // No user id in the log line; access:check lists them.
            Container::getInstance()->make('log')->warning('qiick/laravel-access: a super-admin also holds other roles, so the super-admin bypass is withheld; run access:check.');
            // Read only the stored public UUID, even on models without that column.
            $publicId = $user instanceof Model ? $user->getRawOriginal('public_id') : null;
            Container::getInstance()->make('events')->dispatch(new SuperAdminBypassWithheldEvent(
                is_string($publicId) && Str::isUuid($publicId) ? $publicId : null,
            ));
        }

        return $holdsRole && ! $isWithheld;
    }

    /**
     * Whether the user holds super-admin together with another role in any
     * team, directly or through a live group: the state isSuperAdmin()
     * refuses. Read fresh for access:check and other runtime callers.
     *
     * @api
     */
    public function holdsMixedSuperAdmin(Authenticatable $user): bool
    {
        // Both reads drop the loaded roles relation and use no cache.
        return $this->holdsSuperAdminRole($user) && $this->holdsOtherRoles($user);
    }

    /**
     * Direct Spatie assignment of the super-admin role only (no group path),
     * with the team filter off (C30). Break-glass policies in products use
     * this with TwoFactorPolicyContract::hasUsableFactor(); group-only super-admins are
     * not break-glass eligible.
     */
    public function isDirectSuperAdmin(Authenticatable $user): bool
    {
        return in_array(
            $this->roleCatalog->superAdminRoleName(),
            $this->directGlobalRoleNamesIgnoringTeamFilter($user),
            true,
        ) && $this->isSuperAdmin($user);
    }

    /**
     * Same Spatie principal: morph class (Spatie's model_type) and identifier.
     * Another guard's principal can share the identifier without being the
     * same user; a subclass sharing the morph class is the same principal.
     */
    public function isSamePrincipal(Authenticatable $first, Authenticatable $second): bool
    {
        return $this->principalType($first) === $this->principalType($second)
            && $first->getAuthIdentifier() === $second->getAuthIdentifier();
    }

    /**
     * @return list<string>
     */
    public function permissionsFor(Authenticatable $user): array
    {
        return $this->resolve($user)['permissions'];
    }

    public function hasPermission(Authenticatable $user, string $name, bool $shouldBypassCache = false): bool
    {
        if ($shouldBypassCache) {
            $this->forget($user);
        }

        if ($this->isSuperAdmin($user)) {
            return $this->vocabulary->isPermission($name);
        }

        return in_array($name, $this->permissionsFor($user), true);
    }

    /**
     * Whether the permission is actually assigned to the user (directly,
     * through a direct role or through an active group role), ignoring the
     * super-admin grant. Use isWithinOwnerCeiling() for what an API key may
     * reach; pass `shouldBypassCache` for use-time checks behind a credential.
     */
    public function hasAssignedPermission(Authenticatable $user, string $name, bool $shouldBypassCache = false): bool
    {
        if ($shouldBypassCache) {
            $this->forget($user);
        }

        return in_array($name, $this->resolve($user)['assigned_permissions'], true);
    }

    /**
     * The owner ceiling behind an API credential: what a key owned by this
     * user may reach at most, before the credential's own scopes narrow it.
     * Assigned permissions, or, for an instance super-admin, every permission
     * of the vocabulary and nothing else (decision 2026-11-26): a super-admin
     * alone can then issue a working key. Never the Gate bypass itself:
     * a name outside the vocabulary stays out for a
     * super-admin, even when assigned to them or to the super-admin role row.
     * It applies to every API actor with an owner (keys, OAuth and public API
     * credentials alike); their scopes narrow it. Pass `fresh` for use-time checks, so a demoted
     * owner's keys lose the grant on the next request.
     */
    public function isWithinOwnerCeiling(Authenticatable $owner, string $name, bool $shouldBypassCache = false): bool
    {
        if ($shouldBypassCache) {
            $this->forget($owner);
        }

        // A super-admin's ceiling is the vocabulary exactly: a legacy name
        // assigned to them outside it stays out too (review of PR #58).
        if ($this->isSuperAdmin($owner)) {
            return $this->vocabulary->isPermission($name);
        }

        return $this->hasAssignedPermission($owner, $name);
    }

    public function forget(?Authenticatable $user = null): void
    {
        if ($user === null) {
            $this->flush();

            return;
        }

        $principalType = $this->principalType($user);
        $identifier = $this->identifierKey($user);

        if ($identifier !== null) {
            unset(
                $this->cache[$principalType][$identifier],
                $this->superAdminVerdicts[$principalType][$identifier],
            );
        }

        $this->unsetRelations($user, 'roles', 'permissions', 'groups');
    }

    public function flush(): void
    {
        $this->cache = [];
        $this->superAdminVerdicts = [];
    }

    /** @internal Counts the subject's process-local verdicts for erasure previews. */
    public function cachedVerdictCount(Authenticatable $user): int
    {
        $principalType = $this->principalType($user);
        $identifier = $this->identifierKey($user);

        if ($identifier === null) {
            return 0;
        }

        return array_sum(array_map(count(...), $this->cache[$principalType][$identifier] ?? []))
            + count($this->superAdminVerdicts[$principalType][$identifier] ?? []);
    }

    /**
     * @return array{permissions: list<string>, assigned_permissions: list<string>, role_names: list<string>, role_ids: list<string>}
     */
    private function resolve(Authenticatable $user): array
    {
        $principalType = $this->principalType($user);
        $identifier = $this->identifierKey($user);
        $teamKey = $this->teamKey();

        if ($identifier !== null && isset($this->cache[$principalType][$identifier][$user::class][$teamKey])) {
            return $this->cache[$principalType][$identifier][$user::class][$teamKey];
        }

        // Loaded Eloquent relations may predate erasure or belong to the team
        // that was current when they were loaded (C29).
        if ($user instanceof Model) {
            $user->unsetRelation('roles')->unsetRelation('permissions');
        }

        // The same verdict as isSuperAdmin(), with the instance-level grant
        // added to roles without bringing in another organisation's roles (C30).
        $isSuperAdmin = $this->isSuperAdmin($user);
        $directRoleIds = $this->pluckRoleIds($user);
        $directRoleNames = $this->pluckRoleNames($user);
        $groupRoleIds = $this->groupRoles->roleIdsFor($user);
        $groupRoleNamesIndexedById = $this->roleNamesForIds($groupRoleIds);

        $roleIds = $this->uniqueSortedIds([
            ...$directRoleIds,
            ...($this->registrar->teams ? array_keys($groupRoleNamesIndexedById) : $groupRoleIds),
        ]);

        $assignedPermissions = $this->uniqueSortedStrings([
            ...$this->pluckPermissionNames($user),
            ...$this->permissionNamesForRoleIds($groupRoleNamesIndexedById),
        ]);
        $roleNames = [...$directRoleNames, ...$this->stringsOnly($groupRoleNamesIndexedById)];

        if ($isSuperAdmin) {
            $roleNames[] = $this->roleCatalog->superAdminRoleName();
        }

        $result = [
            'permissions' => $isSuperAdmin ? $this->vocabulary->all() : $assignedPermissions,
            'assigned_permissions' => $assignedPermissions,
            'role_names' => $this->uniqueSortedStrings($roleNames),
            'role_ids' => $roleIds,
        ];

        if ($identifier !== null) {
            $this->cache[$principalType][$identifier][$user::class][$teamKey] = $result;
        }

        return $result;
    }

    /**
     * Whether the user is assigned the global super-admin role, directly or
     * through an instance group, whether or not the bypass is withheld.
     * SuperAdminGuard protects such an account from ordinary admins. Read
     * fresh.
     *
     * @api
     */
    public function holdsSuperAdminRole(Authenticatable $user): bool
    {
        return in_array($this->roleCatalog->superAdminRoleName(), $this->globalRoleNamesIgnoringTeamFilter($user), true);
    }

    /** @internal Erasure can be enabled without the package's role or group tables. */
    public function holdsErasableSuperAdminRole(Authenticatable $user, bool $hasDirectGrants, bool $hasGroupGrants): bool
    {
        $role = $this->roleCatalog->superAdminRoleName();

        return ($hasDirectGrants && in_array($role, $this->directGlobalRoleNamesIgnoringTeamFilter($user), true))
            || ($hasGroupGrants && in_array($role, $this->roleNamesForIds($this->groupRoles->instanceRoleIdsFor($user), isGlobalOnly: true), true));
    }

    /**
     * Finds pending package grants for write checks and target protection.
     *
     * @internal
     */
    public function hasScheduledSuperAdminRole(Authenticatable $user): bool
    {
        return $this->groupRoles instanceof GroupRoleWriteSourceContract
            && in_array(
                $this->roleCatalog->superAdminRoleName(),
                $this->stringsOnly($this->roleNamesForIds($this->groupRoles->scheduledInstanceRoleIdsFor($user), isGlobalOnly: true)),
                true,
            );
    }

    /**
     * Writes reserve super-admin exclusivity from the moment a grant is
     * scheduled. Read-time permissions still depend on effective roles only.
     *
     * @internal
     */
    public function hasConflictingSuperAdminAssignments(Authenticatable $user): bool
    {
        return ($this->hasScheduledSuperAdminRole($user) || $this->holdsSuperAdminRole($user))
            && $this->holdsOtherRoles($user, shouldIncludeScheduledRoles: true);
    }

    /**
     * Locks the user's direct role assignments in every team, and the
     * package group memberships, with locking reads. A locking read is a
     * current read: it waits for a demotion in flight and sees it committed,
     * so SuperAdminGuard takes these locks before any plain read of roles.
     *
     * @internal
     */
    public function lockRoleAssignments(Authenticatable $user): void
    {
        $relation = $this->rolesRelationInEveryTeam($user);

        if ($relation instanceof Relation) {
            $relation->lockForUpdate()->get();
        }

        if ($this->groupRoles instanceof GroupRoleWriteSourceContract) {
            $this->groupRoles->lockMembershipsOf($user);
        }
    }

    /**
     * Restrict native lookups to possible holders before loading and locking users.
     * Product group sources may store assignments elsewhere and need a full sweep.
     * The final verdict still checks exact role names, exclusivity and live windows.
     *
     * @param  Builder<Model>  $users
     * @return Builder<Model>
     *
     * @internal
     */
    public function superAdminCandidates(Builder $users): Builder
    {
        if (! $this->groupRoles instanceof EloquentGroupRoleSource) {
            return $users;
        }

        $user = $users->getModel();

        if (! $user instanceof Authenticatable || $user->getKeyType() !== 'int') {
            return $users;
        }

        $roles = $this->rolesRelationInEveryTeam($user);
        $connection = $user->getConnection();

        if (! $roles instanceof MorphToMany || $roles->getRelated()->getConnection() !== $connection) {
            return $users;
        }

        $role = $roles->getRelated();
        $possibleRoles = $connection->table($role->getTable())->where('name', $this->roleCatalog->superAdminRoleName());

        if ($this->registrar->teams) {
            $possibleRoles->whereNull($this->registrar->teamsKey);
        }

        $roleKeys = $possibleRoles->lockForUpdate()->pluck($role->getKeyName());
        $direct = $connection->table($roles->getTable())->where($roles->getMorphType(), $user->getMorphClass())
            ->whereIn($roles->getRelatedPivotKeyName(), $roleKeys)->lockForUpdate()->pluck($roles->getForeignPivotKeyName());
        $groupMembers = $this->groupRoles->possibleInstanceHolders($user, array_values($roleKeys->all()));

        return $users->whereIntegerInRaw($user->getQualifiedKeyName(), [...$direct->all(), ...$groupMembers]);
    }

    /**
     * Runs `$read` with every query of the super-admin verdict (direct role
     * pivots in every team, role names, and the package group memberships
     * with their groups) as a locking read. A locking read is a current read:
     * inside a REPEATABLE READ transaction that already fixed its snapshot,
     * it still returns the latest committed rows, which SuperAdminGuard's
     * recount needs. A group source without GroupRoleWriteSourceContract
     * reads its store plainly; SuperAdminMutex covers package writes.
     *
     * @internal
     *
     * @template TResult
     *
     * @param  Closure(): TResult  $read
     * @return TResult
     */
    public function withLockingReads(Closure $read): mixed
    {
        $this->isLockingReads = true;
        $groupRoles = $this->groupRoles instanceof GroupRoleWriteSourceContract ? $this->groupRoles : null;

        try {
            return $groupRoles === null ? $read() : $groupRoles->withLockingReads($read);
        } finally {
            $this->isLockingReads = false;
        }
    }

    /**
     * Any role but the global super-admin one, in every team: direct roles
     * with the team filter off, and the roles of every live group the user
     * belongs to (all organisations when the source can list them).
     */
    private function holdsOtherRoles(Authenticatable $user, bool $shouldIncludeScheduledRoles = false): bool
    {
        if (! $this->groupRoles instanceof ListsAllGroupRolesContract && $this->registrar->teams) {
            // Organisation groups the source cannot list may hold other
            // roles, so the user cannot be proved alone: fail closed.
            return true;
        }

        // Load scheduled roles first so a membership starting between the
        // two queries is present in at least one result.
        $scheduledRoleIds = $shouldIncludeScheduledRoles && $this->groupRoles instanceof GroupRoleWriteSourceContract
            ? $this->groupRoles->scheduledRoleIdsFor($user)
            : [];
        $groupRoleIds = $this->groupRoles instanceof ListsAllGroupRolesContract
            ? $this->groupRoles->allRoleIdsFor($user)
            // Without teams there are no organisation groups: the current
            // context already includes the instance ones.
            : $this->groupRoles->roleIdsFor($user);

        $names = [
            ...$this->directRoleNamesInEveryTeam($user),
            ...$this->stringsOnly($this->roleNamesForIds([...$scheduledRoleIds, ...$groupRoleIds], shouldSearchAllTeams: true)),
        ];

        return array_diff($names, [$this->roleCatalog->superAdminRoleName()]) !== [];
    }

    /**
     * Direct role names in every team, team-local ones included.
     *
     * @return list<string>
     */
    private function directRoleNamesInEveryTeam(Authenticatable $user): array
    {
        $relation = $this->rolesRelationInEveryTeam($user);

        if (! $relation instanceof BelongsToMany) {
            return $this->pluckRoleNames($user);
        }

        if ($this->isLockingReads) {
            $relation->lockForUpdate();
        }

        return $this->stringsOnly($relation->pluck($relation->getRelated()->qualifyColumn('name'))->all());
    }

    /** The user's roles relation built without Spatie's team filter, or null without one. */
    private function rolesRelationInEveryTeam(Authenticatable $user): mixed
    {
        // Spatie applies the team filter when it builds the relation.
        $isTeamFiltered = $this->registrar->teams;
        $this->registrar->teams = false;

        try {
            return method_exists($user, 'roles') ? $user->roles() : null;
        } finally {
            $this->registrar->teams = $isTeamFiltered;
        }
    }

    /**
     * @return list<string>
     */
    private function globalRoleNamesIgnoringTeamFilter(Authenticatable $user): array
    {
        // Instance groups only — organisation membership must not mint
        // instance super-admin (is_instance / C30).
        return $this->uniqueSortedStrings([
            ...$this->directGlobalRoleNamesIgnoringTeamFilter($user),
            ...$this->stringsOnly($this->roleNamesForIds($this->groupRoles->instanceRoleIdsFor($user), isGlobalOnly: true)),
        ]);
    }

    /**
     * Direct global role names across every team (C30). Under teams this is a
     * query on a `roles` relation built without Spatie's team filter and
     * restricted to roles with no team id; nothing is loaded on the user, so
     * neither a filtered relation loaded earlier nor this unfiltered read can
     * leak between teams.
     *
     * @return list<string>
     */
    private function directGlobalRoleNamesIgnoringTeamFilter(Authenticatable $user): array
    {
        if (! $this->registrar->teams) {
            if ($user instanceof Model) {
                $user->unsetRelation('roles');
            }

            return $this->pluckRoleNames($user);
        }

        // Spatie applies the team filter when it builds the relation.
        $this->registrar->teams = false;

        try {
            $relation = method_exists($user, 'roles') ? $user->roles() : null;

            if (! $relation instanceof BelongsToMany) {
                // Not an Eloquent HasRoles model: no team-local roles exist.
                return $this->pluckRoleNames($user);
            }
        } finally {
            $this->registrar->teams = true;
        }

        $roleModel = $relation->getRelated();

        if ($this->isLockingReads) {
            $relation->lockForUpdate();
        }

        return $this->stringsOnly(
            $relation
                ->whereNull($roleModel->qualifyColumn($this->registrar->teamsKey))
                ->pluck($roleModel->qualifyColumn('name'))
                ->all(),
        );
    }

    private function unsetRelations(Authenticatable $user, string ...$relations): void
    {
        if (! method_exists($user, 'unsetRelation')) {
            return;
        }

        foreach ($relations as $relation) {
            $user->unsetRelation($relation);
        }
    }

    private function teamKey(): string
    {
        return var_export($this->teamContext->currentId(), true);
    }

    /**
     * Spatie's identity for a model is its morph class (model_type), so a
     * sibling class sharing it is the same principal: a role event on one
     * clears the other's entry. The resolved connection name keeps users of
     * two databases with the same id apart, in identity and in the cache (the
     * boot checks make each reported name a connection's own key). JSON keeps
     * the pair unambiguous when either part contains a separator.
     */
    private function principalType(Authenticatable $user): string
    {
        if ($user instanceof Model) {
            return json_encode([$user->getConnection()->getName(), $user->getMorphClass()], JSON_THROW_ON_ERROR);
        }

        return $user::class;
    }

    private function identifierKey(Authenticatable $user): ?string
    {
        $identifier = $user->getAuthIdentifier();

        if (is_int($identifier) || is_string($identifier)) {
            return (string) $identifier;
        }

        return null;
    }

    /**
     * @return list<int|string>
     */
    private function pluckRoleIds(Authenticatable $user): array
    {
        if (! method_exists($user, 'roles')) {
            return [];
        }

        $relation = $user->roles();

        if (! is_object($relation) || ! method_exists($relation, 'get')) {
            return [];
        }

        // The role model's own key; objects that are not an Eloquent relation
        // (test doubles, custom role stores) expose `id`.
        $roleKeyName = $relation instanceof BelongsToMany ? $relation->getRelated()->getKeyName() : 'id';
        $selectedKey = $relation instanceof BelongsToMany ? $relation->getRelated()->getQualifiedKeyName() : 'id';
        $ids = [];

        foreach (Collection::wrap($relation->get([$selectedKey])) as $role) {
            if (! is_object($role) || ! method_exists($role, 'getAttribute')) {
                continue;
            }

            $roleId = $role->getAttribute($roleKeyName);

            if (is_int($roleId) || is_string($roleId)) {
                $ids[] = $roleId;
            }
        }

        return $ids;
    }

    /**
     * @return list<string>
     */
    private function pluckRoleNames(Authenticatable $user): array
    {
        $relation = $this->isLockingReads && method_exists($user, 'roles') ? $user->roles() : null;

        // Spatie's getRoleNames() loads the relation with a plain read.
        if ($relation instanceof Relation) {
            return $this->stringsOnly($relation->lockForUpdate()->pluck($relation->getRelated()->qualifyColumn('name'))->all());
        }

        if (! method_exists($user, 'getRoleNames')) {
            return [];
        }

        return $this->stringsOnly(Collection::wrap($user->getRoleNames())->all());
    }

    /**
     * @param  array<array-key, mixed>  $values
     * @return list<string>
     */
    private function stringsOnly(array $values): array
    {
        $strings = [];

        foreach ($values as $value) {
            if (is_string($value) && $value !== '') {
                $strings[] = $value;
            }
        }

        return $strings;
    }

    /**
     * Direct permissions and those of direct roles, except the super-admin
     * role's own: a super-admin's web grant is the whole vocabulary anyway,
     * and an API actor's owner ceiling must never include anything that comes
     * from the super-admin role.
     *
     * @return list<string>
     */
    private function pluckPermissionNames(Authenticatable $user): array
    {
        if (! method_exists($user, 'getAllPermissions')) {
            return [];
        }

        if (method_exists($user, 'loadMissing')) {
            $user->loadMissing(['permissions', 'roles.permissions']);
        }

        if (! $user instanceof Model) {
            // Not an Eloquent HasRoles model: no role to set apart.
            return $this->permissionNamesOf(Collection::wrap($user->getAllPermissions())->all());
        }

        // Spatie's direct permissions are the `permissions` relation loaded above.
        $permissions = Collection::wrap($user->getRelationValue('permissions'))->all();

        foreach (Collection::wrap($user->getRelationValue('roles'))->all() as $role) {
            if (! $role instanceof Model || $role->getAttribute('name') === $this->roleCatalog->superAdminRoleName()) {
                continue;
            }

            $permissions = [...$permissions, ...Collection::wrap($role->getRelationValue('permissions'))->all()];
        }

        return $this->permissionNamesOf($permissions);
    }

    /**
     * @param  array<array-key, mixed>  $permissions
     * @return list<string>
     */
    private function permissionNamesOf(array $permissions): array
    {
        $names = [];

        foreach ($permissions as $permission) {
            if (is_object($permission) && method_exists($permission, 'getAttribute')) {
                $names[] = $permission->getAttribute('name');
            }
        }

        return $this->stringsOnly($names);
    }

    /**
     * Keeps the validated role IDs alongside their names for effective role
     * reporting. Exclusivity checks also need to see roles in every team.
     *
     * @param  list<int|string>  $roleIds
     * @return array<int|string, mixed>
     */
    private function roleNamesForIds(array $roleIds, bool $isGlobalOnly = false, bool $shouldSearchAllTeams = false): array
    {
        if ($roleIds === []) {
            return [];
        }

        $roleClass = $this->registrar->getRoleClass();

        if (! is_a($roleClass, Model::class, true)) {
            return [];
        }

        $roleModel = new $roleClass;
        $query = $roleClass::query()->whereIn($roleModel->getKeyName(), $roleIds);

        if (! $shouldSearchAllTeams) {
            $this->restrictRoleBoundary($query, $isGlobalOnly);
        }

        if ($this->isLockingReads) {
            $query->lockForUpdate();
        }

        return $query->pluck('name', $roleModel->getKeyName())->all();
    }

    /**
     * @param  array<int|string, mixed>  $roleNamesIndexedById
     * @return list<string>
     */
    private function permissionNamesForRoleIds(array $roleNamesIndexedById): array
    {
        if ($roleNamesIndexedById === []) {
            return [];
        }

        $permissionClass = $this->registrar->getPermissionClass();

        if (! is_a($permissionClass, Model::class, true)) {
            return [];
        }

        // The super-admin role's own permissions never count. Compared
        // in PHP, exactly like direct roles: a SQL `!=` would follow the
        // column collation and also drop look-alikes such as `Super-Admin`
        // on case-insensitive MySQL / MariaDB.
        $superAdminRoleName = $this->roleCatalog->superAdminRoleName();
        $roleIdsExceptSuperAdmin = array_keys(array_filter(
            $roleNamesIndexedById,
            static fn (mixed $roleName): bool => $roleName !== $superAdminRoleName,
        ));

        $names = [];

        foreach (
            $permissionClass::query()
                ->whereHas('roles', function ($query) use ($roleIdsExceptSuperAdmin): void {
                    $query->whereIn($query->getModel()->getQualifiedKeyName(), $roleIdsExceptSuperAdmin);
                    $this->restrictRoleBoundary($query);
                })
                ->pluck('name') as $permissionName
        ) {
            if (is_string($permissionName)) {
                $names[] = $permissionName;
            }
        }

        return $names;
    }

    /**
     * Enforce the role definition's boundary even for a product group source.
     * Permission reads repeat the constraint in case a role moved after its
     * name was loaded.
     *
     * @param  Builder<Model>  $query
     */
    private function restrictRoleBoundary(Builder $query, bool $isGlobalOnly = false): void
    {
        if (! $this->registrar->teams) {
            return;
        }

        $teamColumn = $query->getModel()->qualifyColumn($this->registrar->teamsKey);
        $teamId = $isGlobalOnly ? null : $this->teamContext->currentId();

        if ($teamId === null) {
            $query->whereNull($teamColumn);

            return;
        }

        $query->where(static function (Builder $boundary) use ($teamColumn, $teamId): void {
            $boundary->whereNull($teamColumn)->orWhere($teamColumn, $teamId);
        });
    }

    /**
     * @param  list<string>  $values
     * @return list<string>
     */
    private function uniqueSortedStrings(array $values): array
    {
        $unique = array_unique($values);
        sort($unique);

        return $unique;
    }

    /**
     * @param  list<int|string>  $values
     * @return list<string>
     */
    private function uniqueSortedIds(array $values): array
    {
        $unique = array_unique(array_map(
            static fn (int|string $value): string => (string) $value,
            $values,
        ));
        sort($unique, SORT_STRING);

        return $unique;
    }
}
