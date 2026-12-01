<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use DateTimeZone;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Laravel\MigrationSettings;

/** Resolves live principal, membership, role and provenance witnesses.
 *
 * @internal
 */
final readonly class PerimeterSubjectsService
{
    public function __construct(
        private ActiveUsersContract $activeUsers,
        private ResourceRegistryService $registry,
        private RoleCatalogContract $roleCatalog,
    ) {}

    /**
     * The owner chain is loaded on the primary and rechecked in the final
     * statement, including unchanged owner links. No owner decision is cached.
     *
     * @return list<array{id: string, type: string, owner: ?string, user: int|string|null, expires: ?string}>
     */
    public function chain(Connection $database, string $principalId, ?string $organisationId, string $instant): array
    {
        $chain = [];

        for ($position = 0; $position < 8; $position++) {
            /** @var object{id: string, type: string, owner_principal_id: ?string, user_id: int|string|null, expires_at: ?string}|null $row */
            $row = $this->active($database, $principalId, $organisationId, $instant)->useWritePdo()->first();

            if ($row === null) {
                return [];
            }

            $chain[] = ['id' => $row->id, 'type' => $row->type, 'owner' => $row->owner_principal_id, 'user' => $row->user_id, 'expires' => $row->expires_at];

            if ($row->owner_principal_id === null) {
                return $chain;
            }

            $principalId = $row->owner_principal_id;
        }

        return [];
    }

    public function active(Connection $database, string $principalId, ?string $organisationId, string $instant): Builder
    {
        $users = $this->activeUsers->query();
        $query = $database->table('principals')->where('id', $principalId)->where('organisation_id', $organisationId)
            ->whereNull('deactivated_at')->where(function (Builder $window) use ($instant): void {
                $window->whereNull('expires_at')->orWhere('expires_at', '>', $instant);
            });

        if ($users->getModel()->getConnection() !== $database) {
            return $query->whereRaw('1 = 0');
        }

        $query->where(function (Builder $active) use ($users): void {
            $model = $users->getModel();
            $active->where('type', '<>', 'user')->orWhereIn('user_id', $users->select($model->getQualifiedKeyName())->toBase());
        });

        return $query;
    }

    public function apply(Builder $grants, PerimeterActorData $actor, string $principalId, int|string|null $userId, string $instant, string $alias, ?ResourceGrantData $delegation = null): void
    {
        $grants->where(function (Builder $subjects) use ($actor, $principalId, $userId, $instant, $alias, $delegation): void {
            $subjects->where(function (Builder $direct) use ($principalId, $alias): void {
                $direct->where("{$alias}.subject_kind", 'principal')->where("{$alias}.principal_id", $principalId);
            });

            if ($userId !== null) {
                $subjects->orWhere(function (Builder $group) use ($actor, $userId, $instant, $alias, $delegation): void {
                    $group->where("{$alias}.subject_kind", 'group')->whereExists(
                        $this->groups($group, $actor, $userId, $instant, $delegation)->whereColumn('member_groups.id', "{$alias}.user_group_id"),
                    );
                });
                $subjects->orWhere(function (Builder $role) use ($actor, $userId, $instant, $alias, $delegation): void {
                    $role->where("{$alias}.subject_kind", 'role')->whereExists(
                        $this->role($role, $actor, $alias)->where(function (Builder $witness) use ($actor, $userId, $instant, $delegation): void {
                            $witness->whereExists($this->directRoles($witness, $actor, $userId))
                                ->orWhereExists($this->groups($witness, $actor, $userId, $instant, $delegation)
                                    ->join('user_group_role', 'user_group_role.user_group_id', '=', 'member_groups.id')
                                    ->whereColumn('user_group_role.role_id', 'access_roles.id')
                                    ->where(function (Builder $assignment): void {
                                        $assignment->where('access_roles.name', '<>', $this->roleCatalog->superAdminRoleName())
                                            ->orWhere('member_groups.is_instance', true);
                                    }));
                        }),
                    );
                });
            }

            $audiences = array_intersect($actor->audiences, $this->registry->audiences);

            if ($audiences !== [] && $delegation === null) {
                $subjects->orWhere(function (Builder $audience) use ($audiences, $alias): void {
                    $audience->where("{$alias}.subject_kind", 'audience')->whereIn("{$alias}.audience", $audiences);
                });
            }
        });
    }

    public function role(Builder $grants, PerimeterActorData $actor, string $alias): Builder
    {
        $roles = config()->string('permission.table_names.roles', 'roles');
        $query = $grants->getConnection()->table($roles.' as access_roles')->selectRaw('1')
            ->whereColumn('access_roles.id', "{$alias}.role_id")->where('access_roles.guard_name', $actor->guard);

        if ($actor->organisationId !== null) {
            $query->where('access_roles.name', '<>', $this->roleCatalog->superAdminRoleName());
        }

        if (config('permission.teams') === true) {
            $team = config()->string('permission.column_names.team_foreign_key', 'team_id');
            $query->where(function (Builder $scoped) use ($team, $actor): void {
                $scoped->whereNull("access_roles.{$team}")->orWhere("access_roles.{$team}", $actor->organisationId);
            });
        }

        return $query;
    }

    public function provenance(Builder $grants, string $principalId, ?string $organisationId, string $alias): void
    {
        $grants->where(function (Builder $sources) use ($principalId, $organisationId, $alias): void {
            $sources->where("{$alias}.source", 'manual');

            foreach ($this->registry->sources as $name => $source) {
                $sources->orWhere(function (Builder $eligible) use ($name, $source, $principalId, $organisationId, $alias): void {
                    $eligible->where("{$alias}.source", $name);

                    if ($source->table === null) {
                        return;
                    }

                    $proof = $eligible->getConnection()->table("{$source->table} as access_source")->selectRaw('1')
                        ->whereColumn("access_source.{$source->publicIdColumn}", "{$alias}.source_public_id")
                        ->whereColumn("access_source.{$source->slotColumn}", "{$alias}.source_slot")
                        ->whereColumn("access_source.{$source->revisionColumn}", "{$alias}.source_revision");

                    if ($source->organisationColumn !== null) {
                        $proof->where("access_source.{$source->organisationColumn}", $organisationId);
                    } elseif ($organisationId !== null) {
                        $proof->whereRaw('1 = 0');
                    }

                    if ($source->principalColumn !== null) {
                        $proof->where("access_source.{$source->principalColumn}", $principalId);
                    }

                    $eligible->whereExists($proof);
                });
            }
        });
    }

    private function directRoles(Builder $query, PerimeterActorData $actor, int|string $userId): Builder
    {
        $table = config()->string('permission.table_names.model_has_roles', 'model_has_roles');
        $modelColumn = config()->string('permission.column_names.model_morph_key', 'model_id');
        $configuredRoleColumn = config('permission.column_names.role_pivot_key');
        $roleColumn = is_string($configuredRoleColumn) && $configuredRoleColumn !== '' ? $configuredRoleColumn : 'role_id';
        $modelClass = MigrationSettings::userModel();
        $direct = $query->getConnection()->table("{$table} as access_direct_role")->selectRaw('1')
            ->whereColumn("access_direct_role.{$roleColumn}", 'access_roles.id')
            ->where("access_direct_role.{$modelColumn}", $userId)->where('access_direct_role.model_type', (new $modelClass)->getMorphClass());

        if (config('permission.teams') === true) {
            $team = config()->string('permission.column_names.team_foreign_key', 'team_id');
            $direct->where("access_direct_role.{$team}", $actor->organisationId);
        }

        return $direct;
    }

    private function groups(Builder $query, PerimeterActorData $actor, int|string $userId, string $instant, ?ResourceGrantData $delegation): Builder
    {
        $memberships = $query->getConnection()->table('user_group_user as access_membership')->selectRaw('1')
            ->join('user_groups as member_groups', 'member_groups.id', '=', 'access_membership.user_group_id')
            ->where('access_membership.user_id', $userId)->where('member_groups.organisation_id', $actor->organisationId)
            ->whereNull('member_groups.deleted_at')
            ->where(function (Builder $starts) use ($instant): void {
                $starts->whereNull('access_membership.starts_at')->orWhere('access_membership.starts_at', '<=', $instant);
            })
            ->where(function (Builder $expires) use ($instant): void {
                $expires->whereNull('access_membership.expires_at')->orWhere('access_membership.expires_at', '>', $instant);
            });

        if ($delegation !== null) {
            $expiresAt = $delegation->expiresAt?->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
            $memberships->where(function (Builder $lifetime) use ($expiresAt): void {
                $lifetime->whereNull('access_membership.expires_at');

                if ($expiresAt !== null) {
                    $lifetime->orWhere('access_membership.expires_at', '>=', $expiresAt);
                }
            });
        }

        return $memberships;
    }
}
