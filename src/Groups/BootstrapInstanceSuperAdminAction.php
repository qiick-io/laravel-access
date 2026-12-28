<?php

declare(strict_types=1);

namespace Qiick\Access\Groups;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use LogicException;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Events\InstanceSuperAdminBootstrappedEvent;
use Qiick\Access\ExclusiveSuperAdmin;
use Qiick\Access\ExclusiveSuperAdminException;
use Qiick\Access\Laravel\MigrationSettings;
use Qiick\Access\Resources\ResourceRoleWriteContextService;
use Spatie\Permission\Guard;
use Spatie\Permission\PermissionRegistrar;

/**
 * Grants the first instance super-admin through a dedicated package group.
 * The product authorizes the one-time setup claim before invoking this action.
 *
 * @api
 */
final readonly class BootstrapInstanceSuperAdminAction
{
    private const string BOOTSTRAP_MARKER = 'instance_super_admin_bootstrapped';

    private const string GROUP_NAME = 'Instance Super Admins';

    /** @internal Resolve through the container. */
    public function __construct(
        private ExclusiveSuperAdmin $exclusive,
        private EffectivePermissionResolver $permissions,
        private ActiveUsersContract $activeUsers,
        private RoleCatalogContract $roleCatalog,
        private ResourceRoleWriteContextService $roles,
        private PermissionRegistrar $registrar,
        private Dispatcher $events,
    ) {}

    /**
     * Call from trusted initial setup after verifying the product's one-time
     * claim or in an operator-controlled installer. Pass the persisted, active
     * account before signing it in. The reserved global role must already exist.
     *
     * Claims the bootstrap and assigns the role in the same authority transaction.
     * Publishes InstanceSuperAdminBootstrappedEvent after the outer commit.
     *
     * @throws LogicException for an ineligible account or an existing bootstrap or holder
     * @throws ExclusiveSuperAdminException for a caller without setup authority or conflicting roles
     * @throws \PDOException SQLSTATE 40001 when the caller must retry the whole setup transaction
     */
    public function execute(Model&Authenticatable $user): void
    {
        $group = new UserGroup(['name' => self::GROUP_NAME]);
        $connection = $group->getConnection();
        $memberClass = config('access.group_member_model') ?? MigrationSettings::userModel();
        $directory = $this->activeUsers->query()->getModel();

        if ($user::class !== $memberClass
            || $user->getConnection() !== $connection
            || $directory->getConnection() !== $connection
            || $user->getTable() !== MigrationSettings::usersTable()
            || $directory->getTable() !== $user->getTable()
            || $directory->getKeyName() !== $user->getKeyName()) {
            throw new LogicException('Bootstrap requires a user from the installation account directory.');
        }

        // ExclusiveSuperAdmin takes the authority lock and checks unattended
        // authority and role exclusivity around this entire write.
        $this->exclusive->write($user, function () use ($user, $group, $connection): void {
            if ($connection->table('access_locks')->insertOrIgnore(['name' => self::BOOTSTRAP_MARKER]) !== 1) {
                throw new LogicException('The first instance super-admin has already been bootstrapped.');
            }

            $this->permissions->withLockingReads(function () use ($user): void {
                if (! $this->permissions->isAccountActive($user)) {
                    throw new LogicException('Bootstrap requires an active user.');
                }

                foreach ($this->permissions->superAdminCandidates($user->newQueryWithoutScopes())->lockForUpdate()->get() as $candidate) {
                    // Pending, inactive and mixed holders still reserve this authority.
                    if ($this->permissions->hasScheduledSuperAdminRole($candidate) || $this->permissions->holdsSuperAdminRole($candidate)) {
                        throw new LogicException('An instance super-admin assignment already exists.');
                    }
                }
            });

            $role = $group->roles()->getRelated()->newQuery()
                ->where('name', $this->roleCatalog->superAdminRoleName())
                ->where('guard_name', Guard::getDefaultName($user));

            if ($this->registrar->teams) {
                $role->whereNull($this->registrar->teamsKey);
            }

            $globalRole = $role->lockForUpdate()->sole();
            $groupPublicId = $group->newUniqueId();
            $this->roles->run($group, function () use ($group, $groupPublicId, $globalRole, $user): void {
                $group->forceFill(['public_id' => $groupPublicId, 'is_instance' => true])->save();
                $group->roles()->attach($globalRole);
                $group->members()->attach($user);
            });

            if (! $this->permissions->holdsSuperAdminRole($user)) {
                throw new LogicException('The configured role source does not recognize the bootstrap assignment.');
            }

            $publicId = $user->newQueryWithoutScopes()->whereKey($user->getKey())->sole()->getRawOriginal('public_id');
            $this->events->dispatch(new InstanceSuperAdminBootstrappedEvent(
                $groupPublicId,
                is_string($publicId) && Str::isUuid($publicId) ? $publicId : null,
            ));
        });
    }
}
