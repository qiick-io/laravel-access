<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Http\Events\RequestHandled;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Events\SuperAdminBypassWithheldEvent;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Laravel\SpatieTeamContext;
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

it('preloads effective grants within one query budget for five and fifty distinct subjects', function (): void {
    $first = Permission::create(['name' => 'direct']);
    $second = Permission::create(['name' => 'via-team-role']);
    $third = Permission::create(['name' => 'via-group']);
    $role = Role::create(['name' => 'reader', 'organisation_id' => getPermissionsTeamId()]);
    $role->givePermissionTo($second);
    $groupRole = Role::create(['name' => 'group-reader']);
    $groupRole->givePermissionTo($third);
    $group = preloadGroup($groupRole, getPermissionsTeamId());
    $users = [];

    foreach (range(1, 50) as $number) {
        $user = SpatieUser::query()->create();
        $user->roles()->attach($role, ['organisation_id' => getPermissionsTeamId()]);
        $user->permissions()->attach($first, ['organisation_id' => getPermissionsTeamId()]);
        $group->members()->attach($user);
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

            foreach ($subjects as $user) {
                expect($resolver->permissionsFor($user))->toBe(['direct', 'via-group', 'via-team-role'])
                    ->and($resolver->roleNamesFor($user))->toBe(['group-reader', 'reader'])
                    ->and($resolver->effectiveRoleIds($user))->toBe([(string) $role->id, (string) $groupRole->id])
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
    $otherTeam = (string) Str::uuid();
    $permission = FakePermissionEnum::CanShowUsers->value;
    preloadGroup($superAdmin, isInstance: true)->members()->attach($administrator);
    preloadGroup($superAdmin, getPermissionsTeamId())->members()->attach($organisationMember);
    $directAdministrator->roles()->attach($superAdmin, ['organisation_id' => $otherTeam]);
    $otherRole = Role::create(['name' => 'other-role', 'organisation_id' => $otherTeam]);
    preloadGroup($otherRole, $otherTeam)->members()->attach($administrator, ['starts_at' => now('UTC')->addSecond()]);
    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$administrator, $organisationMember, $directAdministrator]);

    expect($resolver->isSuperAdmin($administrator))->toBeTrue()
        ->and($resolver->isSuperAdmin($directAdministrator))->toBeTrue()
        ->and($resolver->roleNamesFor($directAdministrator))->toBe(['super-admin'])
        ->and($resolver->isSuperAdmin($organisationMember))->toBeFalse()
        ->and($resolver->hasAssignedPermission($organisationMember, 'outside-vocabulary'))->toBeFalse()
        ->and($resolver->isWithinOwnerCeiling($administrator, 'outside-vocabulary'))->toBeFalse();

    $this->travel(1)->second();
    expect($resolver->isSuperAdmin($administrator))->toBeFalse();
    $resolver->preload([$administrator]);
    expect($resolver->isSuperAdmin($administrator))->toBeFalse();
    Event::assertDispatchedTimes(SuperAdminBypassWithheldEvent::class, 1);

    // Raw writes demonstrate that owner checks must re-read even without an event.
    DB::table('model_has_roles')->where('model_id', $directAdministrator->id)->delete();
    expect($resolver->isWithinOwnerCeiling($directAdministrator, $permission, shouldBypassCache: true))->toBeFalse();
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
        $resolver->preload([$user, $sibling, $otherUser]);
        expect($resolver->permissionsFor($user))->toBe(['edit'])
            ->and($resolver->isSamePrincipal($user, $sibling))->toBeTrue()
            ->and($resolver->permissionsFor($sibling))->toBe([])
            ->and($resolver->isSamePrincipal($user, $otherUser))->toBeFalse()
            ->and($resolver->permissionsFor($otherUser))->toBe([]);
    } finally {
        DB::purge('preload_other');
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
