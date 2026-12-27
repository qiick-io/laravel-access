<?php

declare(strict_types=1);

namespace Qiick\Access;

use Closure;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphToMany;
use Illuminate\Support\Arr;
use LogicException;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Laravel\EloquentGroupRoleSource;

/**
 * Super-admin stands alone (decision 2026-11-26, Excubia #474): an instance
 * super-admin holds no other role, in any team, directly or through a live
 * group.
 *
 * write() is the one supported path for role and group writes (the product's
 * forms, OIDC role sync, API, its own commands): one transaction for every
 * affected user, rows locked, the resulting state checked, everything
 * rolled back when it breaks the rule. Writes
 * that skip it (`permission:assign-role`, a raw pivot attach) cannot leave a
 * hidden super-admin: the resolver withholds the bypass from a mixed holder
 * (fail-closed) and dispatches SuperAdminBypassWithheldEvent.
 *
 * @api
 */
final class ExclusiveSuperAdmin
{
    public function __construct(
        private readonly EffectivePermissionResolver $resolver,
        private readonly RoleCatalogContract $roleCatalog,
        private readonly ConfigRepository $config,
    ) {}

    /**
     * Ids of the users who hold super-admin together with another role, so
     * their bypass is withheld; `access:check` lists them. Candidates are the
     * holders of a role named super-admin, directly or through a live
     * instance group of the package tables, each then read fresh on the
     * primary. Call it only when listsEveryHolder() is true.
     *
     * @return array<int, string> the keys, JSON-encoded
     */
    public function mixedHolderIds(): array
    {
        $userClass = $this->config->get('auth.providers.users.model');

        if (! is_string($userClass) || ! class_exists($userClass)) {
            return [];
        }

        $user = new $userClass;
        $roles = method_exists($user, 'roles') ? $user->roles() : null;

        if (! $roles instanceof MorphToMany) {
            return [];
        }

        $user = $roles->getParent();
        // The exact class the package group source admits (an STI subclass
        // on the users table, sharing its morph class).
        $memberClass = $this->config->get('access.group_member_model') ?? $user::class;
        $member = is_string($memberClass) && is_a($memberClass, Model::class, true) ? new $memberClass : $user;

        // Inside a transaction every read goes to the primary.
        return $user->getConnection()->transaction(function () use ($user, $member, $roles): array {
            $roleModel = $roles->getRelated();
            $superAdminName = $this->roleCatalog->superAdminRoleName();
            $connection = $user->getConnection();

            $direct = $connection->table($roles->getTable())
                ->join($roleModel->getTable(), $roleModel->getQualifiedKeyName(), '=', $roles->getQualifiedRelatedPivotKeyName())
                ->where($roleModel->qualifyColumn('name'), $superAdminName)
                ->where($roles->qualifyPivotColumn($roles->getMorphType()), $user->getMorphClass())
                ->pluck($roles->getQualifiedForeignPivotKeyName())
                ->all();

            $throughGroups = $connection->table('user_group_user')
                ->join('user_groups', 'user_groups.id', '=', 'user_group_user.user_group_id')
                ->join('user_group_role', 'user_group_role.user_group_id', '=', 'user_groups.id')
                ->join($roleModel->getTable(), $roleModel->getQualifiedKeyName(), '=', 'user_group_role.role_id')
                ->where($roleModel->qualifyColumn('name'), $superAdminName)
                ->where('user_groups.is_instance', true)
                ->whereNull('user_groups.deleted_at')
                ->tap(EloquentGroupRoleSource::whereEffectiveMembership(...))
                ->pluck('user_group_user.user_id')
                ->all();

            // Every candidate as the member class: the group source counts
            // that class only, also for a holder whose super-admin is direct.
            return $member->newQueryWithoutScopes()->whereKey([...$direct, ...$throughGroups])->get()
                ->filter(fn (Model $holder): bool => $holder instanceof Authenticatable && $this->resolver->holdsMixedSuperAdmin($holder))
                // JSON keeps an int and a string key apart in the listing.
                ->map(fn (Model $holder): string => json_encode($holder->getKey(), JSON_THROW_ON_ERROR))
                ->unique()
                ->values()
                ->all();
        });
    }

    /**
     * Whether mixedHolderIds() can see every holder: only the package's own
     * group source reads tables the listing can enumerate. Otherwise holders
     * through the product's groups stay unlisted, and access:check says so.
     */
    public function listsEveryHolder(): bool
    {
        return Container::getInstance()->make(GroupRoleSourceContract::class) instanceof EloquentGroupRoleSource;
    }

    /**
     * Whether a list of role names holds super-admin next to another role.
     * Names compare case-insensitively, as a case-insensitive role store does.
     *
     * @param  array<array-key, string>  $roleNames
     */
    public function breaks(array $roleNames): bool
    {
        $names = array_unique(array_map(mb_strtolower(...), $roleNames));

        return in_array(mb_strtolower($this->roleCatalog->superAdminRoleName()), $names, true) && count($names) > 1;
    }

    /**
     * Runs a role or group write atomically for every user it affects: a
     * user's roles, or a group's roles or members (pass every member before
     * and after the change). One transaction on the users' connection, each
     * user row locked in key order; afterwards each user must hold
     * super-admin alone or not at all, else everything rolls back. Scheduled
     * package group grants count as assignments for this check.
     *
     * Pass the acting user for a write someone asked for: a write that makes
     * a user an effective super-admin who was not one before (a promotion,
     * or a mixed holder cleaned up) is refused unless the actor may manage
     * super-admins. The same authority is required when an affected user
     * has a scheduled instance super-admin grant before or after the write.
     * Pass null only for trusted system writes (OIDC sync from the issuer's
     * claims, the product's own commands). Null carries that authority only
     * while nobody acts: no actor is bound in AccessContext or reported by the
     * actor resolver, and the default guard has no user. Otherwise the write
     * runs, but without authority to manage super-admins.
     *
     * @template TResult
     *
     * @param  (Model&Authenticatable)|list<Model&Authenticatable>  $users
     * @param  Closure(): TResult  $write
     * @return TResult
     *
     * @throws ExclusiveSuperAdminException after rolling the write back
     * @throws LogicException when the users live on different connections or a user row is missing, or at READ UNCOMMITTED
     * @throws \PDOException SQLSTATE 40001 when the transaction's snapshot predates another super-admin write
     *
     * It takes SuperAdminMutex first, so inside another transaction whose
     * snapshot predates another super-admin write it throws a serialization
     * failure (SQLSTATE 40001) for that transaction's owner to retry.
     */
    public function write(Model|array $users, Closure $write, ?Authenticatable $actor = null): mixed
    {
        return $this->writeWithAuthority($users, $write, $actor, canTrustUnattendedWrite: true);
    }

    /**
     * An authorised removal by a non-human actor has no super-admin authority.
     *
     * @internal
     *
     * @template TResult
     *
     * @param  (Model&Authenticatable)|list<Model&Authenticatable>  $users
     * @param  Closure(): TResult  $write
     * @return TResult
     */
    public function writeWithoutSuperAdminAuthority(Model|array $users, Closure $write): mixed
    {
        return $this->writeWithAuthority($users, $write, null, canTrustUnattendedWrite: false);
    }

    /**
     * @template TResult
     *
     * @param  (Model&Authenticatable)|list<Model&Authenticatable>  $users
     * @param  Closure(): TResult  $write
     * @return TResult
     */
    private function writeWithAuthority(Model|array $users, Closure $write, ?Authenticatable $actor, bool $canTrustUnattendedWrite): mixed
    {
        $users = array_values(Arr::wrap($users));
        $connection = $this->connectionOf($users);
        SuperAdminMutex::assertCommittedIsolation($connection);

        try {
            return $connection->transaction(function () use ($connection, $users, $write, $actor, $canTrustUnattendedWrite): mixed {
                // The mutex of every super-admin write first, then every user
                // lock: on InnoDB the first plain read fixes the snapshot.
                SuperAdminMutex::acquire($connection);

                $this->lockRows($users);

                // The actor's authority as it stands before the write: a write
                // never grants the authority that allows it.
                $actorMayManage = $actor === null
                    ? $canTrustUnattendedWrite && $this->isUnattended()
                    : $this->mayManageSuperAdmins($actor);
                $wasEffective = [];

                // Only a holder of super-admin can break the rule, so a large
                // group costs a few set queries, not a check of every member.
                foreach ($users as $user) {
                    $this->resolver->forget($user);
                }

                foreach ($this->resolver->possibleSuperAdmins($users) as $index => $user) {
                    if (! $actorMayManage && $this->resolver->hasScheduledSuperAdminRole($user)) {
                        throw ExclusiveSuperAdminException::scheduledChangeBy($user);
                    }

                    $wasEffective[$index] = $this->resolver->hasEffectiveSuperAdminAssignment($user);
                }

                $result = $write();

                foreach ($users as $user) {
                    // The write may have skipped Spatie's events (a raw pivot).
                    $this->resolver->forget($user);
                }

                foreach ($this->resolver->possibleSuperAdmins($users) as $index => $user) {
                    $this->assertHeldAlone($user);

                    // Check pending first so a grant that starts between reads is still caught.
                    if (! $actorMayManage
                        && ($this->resolver->hasScheduledSuperAdminRole($user)
                            || (! ($wasEffective[$index] ?? false) && $this->resolver->hasEffectiveSuperAdminAssignment($user)))
                    ) {
                        throw ExclusiveSuperAdminException::promotionBy($user);
                    }
                }

                return $result;
            });
        } finally {
            // Whatever the outcome, no verdict read inside the transaction survives it.
            foreach ($users as $user) {
                // forget() also drops the loaded roles relation.
                $this->resolver->forget($user);
            }
        }
    }

    /**
     * Locks every user row in key order, so two writes over the same users
     * cannot deadlock.
     *
     * @param  list<Model&Authenticatable>  $users
     *
     * @throws LogicException when a row is missing
     */
    private function lockRows(array $users): void
    {
        foreach (EffectivePermissionResolver::userKeyChunks($users) as [$user, $keys]) {
            $locked = $user->newQueryWithoutScopes()->whereKey($keys)->orderBy($user->getQualifiedKeyName())->lockForUpdate()->pluck($user->getQualifiedKeyName());

            if ($locked->count() !== count($keys)) {
                throw new LogicException('ExclusiveSuperAdmin::write() needs every user row to exist.');
            }
        }
    }

    /**
     * @param  list<Model&Authenticatable>  $users
     */
    private function connectionOf(array $users): Connection
    {
        $connections = array_unique(array_map(fn (Model $user): int => spl_object_id($user->getConnection()), $users));

        if (count($connections) !== 1) {
            throw new LogicException('ExclusiveSuperAdmin::write() needs at least one user, all on one connection.');
        }

        return $users[0]->getConnection();
    }

    /**
     * Whether nobody acts, so a missing actor means the system itself. The
     * bound actor counts on its own: a product resolver can never hide it.
     */
    private function isUnattended(): bool
    {
        $container = Container::getInstance();

        foreach ([AccessContext::current(), $container->make(ActorResolverContract::class)->current()] as $context) {
            if ($context !== null && ($context->kind !== ActorKindEnum::Unattended || $context->user !== null)) {
                return false;
            }
        }

        // hasUser(), not user(): a stale session must not resolve to a user this write creates.
        return ! $container->make(AuthFactory::class)->guard()->hasUser();
    }

    private function mayManageSuperAdmins(Authenticatable $actor): bool
    {
        $this->resolver->forget($actor);

        return Container::getInstance()->make(SuperAdminGuard::class)->canManageSuperAdmins($actor);
    }

    /**
     * @throws ExclusiveSuperAdminException when effective or scheduled assignments conflict
     */
    public function assertHeldAlone(Authenticatable $user): void
    {
        if ($this->resolver->hasConflictingSuperAdminAssignments($user)) {
            throw ExclusiveSuperAdminException::forUser($user);
        }
    }
}
