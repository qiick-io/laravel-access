<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User;
use Illuminate\Foundation\Http\Events\RequestHandled;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Data\PreloadedPermissionFactsData;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Events\SuperAdminBypassWithheldEvent;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
use Qiick\Access\Laravel\SpatieTeamContext;
use Qiick\Access\Tests\Support\FakeAuthenticatable;
use Qiick\Access\Tests\Support\FakePermissionEnum;
use Qiick\Access\Tests\Support\SpatieUser;
use Qiick\Access\Tests\Support\UuidTeamPermissionMigration;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

beforeEach(function (): void {
    config()->set('auth.providers.users.model', SpatieUser::class);
    config()->set('permission.teams', true);
    config()->set('permission.column_names.team_foreign_key', 'organisation_id');
    app()->singleton(TeamContextContract::class, SpatieTeamContext::class);
    $registrar = app(PermissionRegistrar::class);
    $registrar->teams = true;
    $registrar->teamsKey = 'organisation_id';
    app()->forgetScopedInstances();

    Schema::create('users', function (Blueprint $table): void {
        $table->id();
    });
    UuidTeamPermissionMigration::make()->up();
    (require dirname(__DIR__, 2).'/database/migrations/groups/2026_11_22_120000_create_user_groups_tables.php')->up();
    app(TeamContextContract::class)->switchTo((string) Str::uuid());
});

afterEach(function (): void {
    foreach (['user_group_user', 'user_group_role', 'user_groups', 'model_has_roles', 'model_has_permissions', 'role_has_permissions', 'roles', 'permissions', 'users'] as $table) {
        Schema::dropIfExists($table);
    }
});

function preloadGroup(Role $role, ?string $organisation = null, bool $isInstance = false): UserGroup
{
    $group = UserGroup::query()->forceCreate([
        'name' => (string) Str::uuid(),
        'organisation_id' => $organisation,
        'is_instance' => $isInstance,
    ]);
    $group->roles()->attach($role);

    return $group;
}

it('preloads account activity along with role grants without querying on warm Gate checks', function (): void {
    Schema::table('users', static function (Blueprint $table): void {
        $table->boolean('is_active')->default(true);
    });
    $activeUsers = Mockery::mock(ActiveUsersContract::class);
    $activeUsers->shouldReceive('query')->once()->andReturnUsing(static fn () => SpatieUser::query()->where('is_active', true));
    app()->instance(ActiveUsersContract::class, $activeUsers);

    $permission = Permission::create(['name' => FakePermissionEnum::CanShowUsers->value]);
    $active = SpatieUser::query()->create();
    $inactive = SpatieUser::query()->create(['is_active' => false]);
    $active->givePermissionTo($permission);
    $inactive->givePermissionTo($permission);
    app(EffectivePermissionResolver::class)->preload([$active, $inactive]);

    DB::enableQueryLog();

    try {
        DB::flushQueryLog();
        expect(Gate::forUser($active)->allows($permission->name))->toBeTrue()
            ->and(Gate::forUser($inactive)->allows($permission->name))->toBeFalse()
            ->and(DB::getQueryLog())->toBe([]);
    } finally {
        DB::disableQueryLog();
    }
});

it('preloads effective grants within one query budget for five and fifty distinct subjects', function (): void {
    $first = Permission::create(['name' => 'direct']);
    $second = Permission::create(['name' => 'via-team-role']);
    $third = Permission::create(['name' => 'via-group']);
    $role = Role::create(['name' => 'reader', 'organisation_id' => getPermissionsTeamId()]);
    $role->givePermissionTo($second);
    $groupRole = Role::create(['name' => 'group-reader']);
    $groupRole->givePermissionTo($third, Permission::create(['name' => 'via-group-second']));
    $emptyNameId = DB::table('permissions')->insertGetId(['name' => '', 'guard_name' => 'web']);
    $groupRole->permissions()->attach($emptyNameId);
    $group = preloadGroup($groupRole, getPermissionsTeamId());
    $alternateRole = Role::create(['name' => 'alternate-reader']);
    $alternateRole->givePermissionTo(Permission::create(['name' => 'alternate']));
    $alternate = preloadGroup($alternateRole, getPermissionsTeamId());
    $users = [];

    foreach (range(1, 50) as $number) {
        $user = SpatieUser::query()->create();
        $user->roles()->attach($role, ['organisation_id' => getPermissionsTeamId()]);
        $user->permissions()->attach($first, ['organisation_id' => getPermissionsTeamId()]);
        ($number % 2 === 0 ? $alternate : $group)->members()->attach($user);
        $users[] = $user;
    }

    $resolver = app(EffectivePermissionResolver::class);
    $queryCounts = [];

    foreach ([5, 50] as $size) {
        $resolver->flush();
        DB::flushQueryLog();
        DB::enableQueryLog();

        try {
            $subjects = array_slice($users, 0, $size);
            $resolver->preload($subjects);
            $queryCounts[] = count(DB::getQueryLog());

            foreach ($subjects as $index => $user) {
                $hasAlternateRole = $index % 2 === 1;
                expect($resolver->permissionsFor($user))->toBe($hasAlternateRole
                    ? ['alternate', 'direct', 'via-team-role']
                    : ['direct', 'via-group', 'via-group-second', 'via-team-role'])
                    ->and($resolver->roleNamesFor($user))->toBe([$hasAlternateRole ? 'alternate-reader' : 'group-reader', 'reader'])
                    ->and($resolver->effectiveRoleIds($user))->toBe([(string) $role->id, (string) ($hasAlternateRole ? $alternateRole->id : $groupRole->id)])
                    ->and($resolver->isSuperAdmin($user))->toBeFalse();
            }

            expect(DB::getQueryLog())->toHaveCount(end($queryCounts));
        } finally {
            DB::disableQueryLog();
        }
    }

    expect($queryCounts[0])->toBeGreaterThan(0)->toBeLessThanOrEqual(12)
        ->and($queryCounts[1])->toBe($queryCounts[0]);
});

it('preloads only groups and direct grants inside their effective team and time boundaries', function (): void {
    $this->freezeSecond();
    $user = SpatieUser::query()->create();
    $organisation = getPermissionsTeamId();
    $otherTeam = (string) Str::uuid();
    $editor = Role::create(['name' => 'editor', 'organisation_id' => null]);
    $editor->givePermissionTo(Permission::create(['name' => 'edit']));
    $reader = Role::create(['name' => 'other-team-reader', 'organisation_id' => null]);
    $reader->givePermissionTo(Permission::create(['name' => 'read']));
    $group = preloadGroup($editor, $organisation);
    $group->members()->attach($user, ['expires_at' => now('UTC')->addSecond()]);
    preloadGroup($reader, $otherTeam)->members()->attach($user);
    $deleted = preloadGroup($reader, $organisation);
    $deleted->members()->attach($user);
    $deleted->delete();
    $user->roles()->attach($reader, ['organisation_id' => $otherTeam]);
    $team = app(TeamContextContract::class);
    $team->switchTo($otherTeam);
    $user->load('roles');
    $team->switchTo($organisation);

    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$user]);
    expect($resolver->permissionsFor($user))->toBe(['edit'])
        ->and($user->getRelation('roles')->pluck('name')->all())->toBe(['other-team-reader']);

    $this->travel(1)->second();
    expect($resolver->permissionsFor($user))->toBe([]);

    expect($resolver->cachedVerdictCount($user))->toBe(2);
    $customGroup = new class extends UserGroup {};
    $deleted = $customGroup->newQuery()->withTrashed()->findOrFail($deleted->id);
    $deleted->restore();
    expect($resolver->permissionsFor($user))->toBe(['read']);
    $resolver->preload([$user]);
    $deleted->delete();
    expect($resolver->permissionsFor($user))->toBe([]);

    $team->switchTo($otherTeam);
    expect($resolver->permissionsFor($user))->toBe(['read']);
});

it('observes instance-only exclusive super-admin and the fresh API ceiling after preload', function (): void {
    $this->freezeSecond();
    Event::fake([SuperAdminBypassWithheldEvent::class]);
    $superAdmin = Role::create(['name' => 'super-admin', 'organisation_id' => null]);
    $superAdmin->givePermissionTo(Permission::create(['name' => 'outside-vocabulary']));
    $administrator = SpatieUser::query()->create();
    $organisationMember = SpatieUser::query()->create();
    $directAdministrator = SpatieUser::query()->create();
    $otherMorphAdministrator = SpatieUser::query()->create();
    $teamAdministrator = SpatieUser::query()->create();
    $mixedDirectAdministrator = SpatieUser::query()->create();
    $otherTeam = (string) Str::uuid();
    $permission = FakePermissionEnum::CanShowUsers->value;
    preloadGroup($superAdmin, isInstance: true)->members()->attach($administrator);
    preloadGroup($superAdmin, getPermissionsTeamId())->members()->attach($organisationMember);
    $directAdministrator->roles()->attach($superAdmin, ['organisation_id' => $otherTeam]);
    $otherRole = Role::create(['name' => 'other-role', 'organisation_id' => $otherTeam]);
    preloadGroup($otherRole, $otherTeam)->members()->attach($administrator, ['starts_at' => now('UTC')->addSecond()]);
    // Cover a legacy team-local role with the reserved name.
    $localSuperAdminId = DB::table('roles')->insertGetId([
        'name' => 'super-admin',
        'guard_name' => 'web',
        'organisation_id' => getPermissionsTeamId(),
    ]);
    $teamAdministrator->roles()->attach($localSuperAdminId, ['organisation_id' => getPermissionsTeamId()]);
    DB::table('model_has_roles')->insert([
        'role_id' => $superAdmin->id,
        'model_id' => $otherMorphAdministrator->id,
        'model_type' => 'secondary-principal',
        'organisation_id' => $otherTeam,
    ]);
    $mixedDirectAdministrator->roles()->attach($superAdmin, ['organisation_id' => getPermissionsTeamId()]);
    $mixedDirectAdministrator->roles()->attach($otherRole, ['organisation_id' => $otherTeam]);
    $reader = Role::create(['name' => 'reader']);
    $reader->givePermissionTo(Permission::create(['name' => 'ordinary-read']));
    $mixedDirectAdministrator->roles()->attach($reader, ['organisation_id' => getPermissionsTeamId()]);
    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$administrator, $organisationMember, $directAdministrator, $otherMorphAdministrator, $teamAdministrator, $mixedDirectAdministrator]);

    expect($resolver->isSuperAdmin($administrator))->toBeTrue()
        ->and($resolver->isSuperAdmin($directAdministrator))->toBeTrue()
        ->and($resolver->roleNamesFor($directAdministrator))->toBe(['super-admin'])
        ->and($resolver->isSuperAdmin($organisationMember))->toBeFalse()
        ->and($resolver->isSuperAdmin($otherMorphAdministrator))->toBeFalse()
        ->and($resolver->isSuperAdmin($teamAdministrator))->toBeFalse()
        ->and($resolver->isSuperAdmin($mixedDirectAdministrator))->toBeFalse()
        ->and($resolver->permissionsFor($mixedDirectAdministrator))->toBe(['ordinary-read'])
        ->and($resolver->hasAssignedPermission($organisationMember, 'outside-vocabulary'))->toBeFalse()
        ->and($resolver->isWithinOwnerCeiling($administrator, 'outside-vocabulary'))->toBeFalse();

    Event::assertDispatchedTimes(SuperAdminBypassWithheldEvent::class, 1);
    $this->travel(1)->second();
    $resolver->preload([$administrator, $directAdministrator]);
    expect($resolver->isSuperAdmin($administrator))->toBeFalse()
        ->and($resolver->isSuperAdmin($directAdministrator))->toBeTrue();
    Event::assertDispatchedTimes(SuperAdminBypassWithheldEvent::class, 2);

    // Raw writes demonstrate that owner checks must re-read even without an event.
    DB::table('model_has_roles')->where('model_id', $directAdministrator->id)->delete();
    expect($resolver->isWithinOwnerCeiling($directAdministrator, $permission, shouldBypassCache: true))->toBeFalse();
});

it('ignores a preloaded verdict during locking reads', function (): void {
    $admin = SpatieUser::query()->create();
    $role = Role::create(['name' => 'super-admin', 'organisation_id' => null]);
    $admin->roles()->attach($role, ['organisation_id' => getPermissionsTeamId()]);
    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$admin]);
    expect($resolver->isSuperAdmin($admin))->toBeTrue();

    DB::transaction(function () use ($admin, $resolver): void {
        DB::table('model_has_roles')->where('model_id', $admin->id)->delete();
        expect($resolver->withLockingReads(fn () => $resolver->isSuperAdmin($admin)))->toBeFalse();
    });
});

it('discards a preload exactly at a fractional membership boundary', function (): void {
    $loadedAt = CarbonImmutable::parse('2026-12-01 10:00:00.000000', 'UTC');
    $expiresAt = CarbonImmutable::parse('2026-12-01 10:00:00.500000', 'UTC');
    $facts = new PreloadedPermissionFactsData([], [], [], false, false, $loadedAt, $expiresAt);

    expect($facts->isCurrentAt($loadedAt))->toBeTrue()
        ->and($facts->isCurrentAt($expiresAt->subMicrosecond()))->toBeTrue()
        ->and($facts->isCurrentAt($expiresAt->setTimezone('Europe/Berlin')))->toBeFalse();
});

it('evicts preloaded grants after user, role and membership writes and transaction rollback', function (): void {
    $user = SpatieUser::query()->create();
    $role = Role::create(['name' => 'editor']);
    $permission = Permission::create(['name' => 'edit']);
    $role->givePermissionTo($permission);
    $group = preloadGroup($role, getPermissionsTeamId());
    $group->members()->attach($user);
    $direct = Permission::create(['name' => 'direct']);
    $user->givePermissionTo($direct);
    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$user]);
    expect($resolver->permissionsFor($user))->toBe(['direct', 'edit']);
    $user->fresh()->revokePermissionTo($direct);
    expect($resolver->permissionsFor($user))->toBe(['edit']);

    $resolver->preload([$user]);
    $role->revokePermissionTo($permission);
    expect($resolver->permissionsFor($user))->toBe([]);
    $role->givePermissionTo($permission);
    $resolver->preload([$user]);
    $group->members()->updateExistingPivot($user->id, ['expires_at' => now('UTC')->subSecond()]);
    expect($resolver->permissionsFor($user))->toBe([]);

    DB::beginTransaction();

    try {
        $group->members()->updateExistingPivot($user->id, ['expires_at' => null]);
        $resolver->preload([$user]);
        expect($resolver->permissionsFor($user))->toBe(['edit']);
    } finally {
        DB::rollBack();
    }

    expect($resolver->permissionsFor($user))->toBe([]);

    $user->assignRole($role);
    $resolver->preload([$user]);
    expect($resolver->permissionsFor($user))->toBe(['edit']);
    $user->fresh()->removeRole($role);
    expect($resolver->permissionsFor($user))->toBe([]);
});

it('keeps preloaded grants apart across databases and morph classes', function (): void {
    $user = SpatieUser::query()->create();
    $role = Role::create(['name' => 'editor']);
    $permission = Permission::create(['name' => 'edit']);
    $role->givePermissionTo($permission);
    preloadGroup($role, getPermissionsTeamId())->members()->attach($user);
    $sibling = new class extends SpatieUser
    {
        public function getMorphClass(): string
        {
            return SpatieUser::class;
        }
    };
    $sibling = $sibling->newQuery()->findOrFail($user->id);
    $differentTable = (clone $user)->setTable('different_users');
    config()->set('database.connections.preload_other', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
    $default = DB::getDefaultConnection();

    try {
        DB::setDefaultConnection('preload_other');
        Schema::create('users', function (Blueprint $table): void {
            $table->id();
        });
        UuidTeamPermissionMigration::make()->up();
        $otherUser = SpatieUser::query()->create(['id' => $user->id])->setConnection('preload_other');
    } finally {
        DB::setDefaultConnection($default);
    }

    try {
        $resolver = app(EffectivePermissionResolver::class);
        $resolver->preload([$user, $sibling, $otherUser, $differentTable]);
        expect($resolver->cachedVerdictCount($user))->toBe(3)
            ->and($resolver->cachedVerdictCount($otherUser))->toBe(1);
        expect($resolver->permissionsFor($user))->toBe(['edit'])
            ->and($resolver->isSamePrincipal($user, $sibling))->toBeTrue()
            ->and($resolver->permissionsFor($sibling))->toBe([])
            ->and($resolver->permissionsFor($differentTable))->toBe([])
            ->and($resolver->isSamePrincipal($user, $otherUser))->toBeFalse()
            ->and($resolver->permissionsFor($otherUser))->toBe([]);
    } finally {
        DB::purge('preload_other');
    }
});

it('keeps the group team and Spatie pivot team in the preload boundary', function (): void {
    $user = SpatieUser::query()->create();
    $groupTeam = getPermissionsTeamId();
    $pivotTeam = $groupTeam;
    $otherTeam = (string) Str::uuid();
    $teams = Mockery::mock(TeamContextContract::class);
    $teams->shouldReceive('currentId')->andReturnUsing(static function () use (&$groupTeam) {
        return $groupTeam;
    });
    app()->instance(TeamContextContract::class, $teams);
    app()->forgetScopedInstances();

    $role = Role::create(['name' => 'group-role', 'organisation_id' => null]);
    $role->givePermissionTo(Permission::create(['name' => 'from-group']));
    preloadGroup($role, $groupTeam)->members()->attach($user);
    $permission = Permission::create(['name' => 'from-pivot']);
    $user->givePermissionTo($permission);
    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$user]);
    expect($resolver->permissionsFor($user))->toBe(['from-group', 'from-pivot']);

    // The host can supply its group context independently from Spatie's pivots.
    $groupTeam = $otherTeam;
    expect($resolver->permissionsFor($user))->toBe(['from-pivot']);
    $groupTeam = $pivotTeam;
    $resolver->preload([$user]);
    app(PermissionRegistrar::class)->setPermissionsTeamId($otherTeam);
    expect($resolver->permissionsFor($user))->toBe(['from-group']);
});

it('preloads without teams using only one direct role query', function (): void {
    config()->set('permission.teams', false);
    app(PermissionRegistrar::class)->teams = false;
    $user = SpatieUser::query()->create();
    $team = getPermissionsTeamId();
    $role = Role::create(['name' => 'group-role', 'organisation_id' => null]);
    $group = preloadGroup($role);
    $group->members()->attach($user);
    $admin = SpatieUser::query()->create();
    $superAdmin = Role::create(['name' => 'super-admin', 'organisation_id' => null]);
    $admin->roles()->attach($superAdmin, ['organisation_id' => $team]);
    $globalScopes = Role::getAllGlobalScopes();
    Role::addGlobalScope('visible-definitions', static fn ($query) => $query->where('name', '!=', 'group-role'));

    try {
        $resolver = app(EffectivePermissionResolver::class);
        DB::flushQueryLog();
        DB::enableQueryLog();
        $resolver->preload([$user, $admin]);
        expect($resolver->effectiveRoleIds($user))->toBe([(string) $role->id])
            ->and($resolver->roleNamesFor($user))->toBe([])
            ->and($resolver->isSuperAdmin($admin))->toBeTrue();
        $queries = array_column(DB::getQueryLog(), 'query');
        expect(array_filter($queries, static fn (string $query): bool => str_contains($query, 'model_has_roles')))->toHaveCount(1);
    } finally {
        DB::disableQueryLog();
        Role::setAllGlobalScopes($globalScopes);
    }
});

it('skips unsupported subjects and group sources during preload', function (): void {
    $user = SpatieUser::query()->create();
    $customRoles = new class extends SpatieUser
    {
        public function roles(): BelongsToMany
        {
            return parent::roles();
        }
    };
    $customPermissions = new class extends SpatieUser
    {
        public function permissions(): BelongsToMany
        {
            return parent::permissions();
        }
    };
    $customRoleNames = new class extends SpatieUser
    {
        public function getRoleNames(): Collection
        {
            return collect(['custom']);
        }
    };
    $customIdentifier = new class extends SpatieUser
    {
        public function getAuthIdentifier(): string
        {
            return 'non-model-key';
        }
    };
    $withoutRoles = new class extends User
    {
        protected $table = 'users';
    };
    $noModel = new FakeAuthenticatable(1);
    $resolver = app(EffectivePermissionResolver::class);
    DB::flushQueryLog();
    DB::enableQueryLog();

    try {
        $resolver->preload([
            $noModel,
            new SpatieUser(['id' => $user->id]),
            $withoutRoles->newFromBuilder(['id' => $user->id]),
            $customRoles->newFromBuilder(['id' => $user->id]),
            $customPermissions->newFromBuilder(['id' => $user->id]),
            $customRoleNames->newFromBuilder(['id' => $user->id]),
            $customIdentifier->newFromBuilder(['id' => $user->id]),
        ]);
        expect(DB::getQueryLog())->toBe([]);
        $resolver->withLockingReads(fn () => $resolver->preload([$user]));
        expect(DB::getQueryLog())->toBe([]);

        $roleModel = new class extends Role
        {
            public function getKeyType(): string
            {
                return 'string';
            }
        };
        $registrar = app(PermissionRegistrar::class);
        $registrar->setRoleClass($roleModel::class);
        $resolver->preload([$user]);
        expect(DB::getQueryLog())->toBe([]);
        $registrar->setRoleClass(Role::class);

        $resolver->preload([$noModel, $user]);
        expect($resolver->cachedVerdictCount($user))->toBe(1)
            ->and($resolver->isSuperAdmin($noModel))->toBeFalse()
            ->and(array_filter(
                array_column(DB::getQueryLog(), 'query'),
                static fn (string $query): bool => str_contains($query, 'role_has_permissions'),
            ))->toBe([]);
        DB::flushQueryLog();

        app()->instance(GroupRoleSourceContract::class, Mockery::mock(GroupRoleSourceContract::class));
        app()->forgetInstance(EffectivePermissionResolver::class);
        app(EffectivePermissionResolver::class)->preload([$user]);
        expect(DB::getQueryLog())->toBe([]);
    } finally {
        DB::disableQueryLog();
    }
});

it('skips group queries for ineligible users and fails closed on invalid role definitions', function (): void {
    $member = SpatieUser::query()->create();
    $otherTable = (clone $member)->setTable('other_users');
    $source = app(EloquentGroupRoleSource::class);
    $instant = now('UTC')->toDateTimeString();
    $empty = ['current' => [], 'instance' => [], 'all' => [], 'transitions' => []];
    DB::flushQueryLog();
    DB::enableQueryLog();

    try {
        expect($source->batchRoleIds([$otherTable], $instant))->toBe($empty)
            ->and(DB::getQueryLog())->toBe([]);
        config()->set('permission.models.role', null);
        expect($source->batchRoleIds([$member], $instant))->toBe($empty)
            ->and(DB::getQueryLog())->toBe([]);
    } finally {
        DB::disableQueryLog();
        config()->set('permission.models.role', Role::class);
    }
});

it('uses the earlier of a pending grant and a live membership expiry', function (): void {
    $this->freezeSecond();
    $user = SpatieUser::query()->create();
    $other = SpatieUser::query()->create();
    $reader = Role::create(['name' => 'reader']);
    $editor = Role::create(['name' => 'editor']);
    $readers = preloadGroup($reader, getPermissionsTeamId());
    $editors = preloadGroup($editor, getPermissionsTeamId());
    $firstTransition = now('UTC')->addSecond();
    $secondTransition = now('UTC')->addSeconds(2);
    $readers->members()->attach($user, ['expires_at' => $firstTransition]);
    $editors->members()->attach($user, ['starts_at' => $secondTransition]);
    $readers->members()->attach($other, ['expires_at' => $secondTransition]);
    $editors->members()->attach($other, ['starts_at' => $firstTransition]);
    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$user, $other]);
    expect($resolver->roleNamesFor($user))->toBe(['reader'])
        ->and($resolver->roleNamesFor($other))->toBe(['reader']);
    $this->travel(1)->second();
    expect($resolver->roleNamesFor($user))->toBe([])
        ->and($resolver->roleNamesFor($other))->toBe(['editor', 'reader']);
});

it('keeps large preloads within the subject bindings budget', function (): void {
    DB::table('users')->insert(array_map(static fn (int $identifier): array => ['id' => $identifier], range(1, 201)));
    $users = SpatieUser::query()->orderBy('id')->get();
    $resolver = app(EffectivePermissionResolver::class);
    DB::enableQueryLog();

    try {
        foreach ([200 => [200], 201 => [200, 1]] as $size => $expectedBindings) {
            DB::flushQueryLog();
            $resolver->preload($users->take($size));
            $queries = array_filter(
                DB::getQueryLog(),
                static fn (array $query): bool => str_contains($query['query'], 'next_start'),
            );
            $batchSizes = array_values(array_map(static fn (array $query): int => count($query['bindings']) - 2, $queries));
            expect($batchSizes)->toBe($expectedBindings);
        }
    } finally {
        DB::disableQueryLog();
    }
});

it('reloads a batch that was read after the current clock instant', function (): void {
    $this->freezeSecond();
    $user = SpatieUser::query()->create();
    $role = Role::create(['name' => 'member']);
    preloadGroup($role, getPermissionsTeamId())->members()->attach($user, ['starts_at' => now('UTC')]);
    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$user]);
    expect($resolver->roleNamesFor($user))->toBe(['member']);
    $this->travel(-1)->second();
    expect($resolver->roleNamesFor($user))->toBe([]);
});

it('discards in-flight facts when a model event changes the grants being loaded', function (): void {
    $user = SpatieUser::query()->create();
    $role = Role::create(['name' => 'editor']);
    $permission = Permission::create(['name' => 'edit']);
    $role->givePermissionTo($permission);
    preloadGroup($role, getPermissionsTeamId())->members()->attach($user);
    $isRevoked = false;
    Role::retrieved(static function (Role $retrieved) use ($role, $permission, &$isRevoked): void {
        if ($retrieved->id === $role->id && ! $isRevoked) {
            $isRevoked = true;
            $retrieved->revokePermissionTo($permission);
        }
    });

    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$user]);
    expect($isRevoked)->toBeTrue()
        ->and($resolver->permissionsFor($user))->toBe([]);
});

it('clears preloaded facts at the request boundary and when permission definitions change', function (): void {
    $user = SpatieUser::query()->create();
    $permission = Permission::create(['name' => 'before']);
    $user->givePermissionTo($permission);
    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$user]);
    expect($resolver->permissionsFor($user))->toBe(['before']);
    $permission->update(['name' => 'after']);
    expect($resolver->permissionsFor($user))->toBe(['after']);

    $resolver->preload([$user]);
    DB::table('model_has_permissions')->where('model_id', $user->id)->delete();
    event(new RequestHandled(Request::create('/'), response('ok')));
    expect($resolver->permissionsFor($user))->toBe([]);
});
