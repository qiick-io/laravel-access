<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
use Qiick\Access\Laravel\NoTeamContext;
use Qiick\Access\Laravel\SpatieTeamContext;
use Qiick\Access\Tests\Support\FakePermissionEnum;
use Qiick\Access\Tests\Support\SpatieUser;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

/*
 * Spatie teams on, TeamContextContract left at the package default
 * (NoTeamContext), team selected the Spatie way (setPermissionsTeamId()).
 * Boot refuses this setup; the resolver must still keep organisations apart.
 */

pest()->group('engines');

beforeEach(function (): void {
    config()->set('permission.teams', true);
    config()->set('permission.column_names.team_foreign_key', 'organisation_id');
    config()->set('auth.providers.users.model', SpatieUser::class);

    foreach (['model_has_permissions', 'model_has_roles', 'role_has_permissions', 'permissions', 'roles', 'users', 'user_group_role', 'user_group_user', 'user_groups'] as $table) {
        Schema::dropIfExists($table);
    }

    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email')->nullable();
    });
    (require dirname(__DIR__, 2).'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub')->up();
    (require dirname(__DIR__, 2).'/database/migrations/groups/2026_11_22_120000_create_user_groups_tables.php')->up();
    (new ReflectionProperty(Model::class, 'guardableColumns'))->setValue(null, []);

    $registrar = app(PermissionRegistrar::class);
    $registrar->teams = true;
    $registrar->forgetCachedPermissions();
    $this->app->forgetInstance(EffectivePermissionResolver::class);
});

afterEach(function (): void {
    app(PermissionRegistrar::class)->setPermissionsTeamId(null);

    foreach (['user_group_role', 'user_group_user', 'user_groups', 'model_has_permissions', 'model_has_roles', 'role_has_permissions', 'permissions', 'roles', 'users'] as $table) {
        Schema::dropIfExists($table);
    }
});

it('does not serve organisation one permissions after Spatie switches to organisation two', function (): void {
    expect(app(TeamContextContract::class))->toBeInstanceOf(NoTeamContext::class);

    $registrar = app(PermissionRegistrar::class);
    $registrar->setPermissionsTeamId(1);
    $permission = Permission::create(['name' => FakePermissionEnum::CanShowUsers->value, 'guard_name' => 'web']);
    $role = Role::create(['name' => 'org-editor', 'guard_name' => 'web', 'organisation_id' => 1]);
    $role->givePermissionTo($permission);
    $user = SpatieUser::query()->create(['email' => 'editor@example.com']);
    $user->assignRole($role);

    $resolver = app(EffectivePermissionResolver::class);
    expect($resolver->hasPermission($user, FakePermissionEnum::CanShowUsers->value))->toBeTrue();

    // The same request moves to organisation two, where the user holds nothing.
    $registrar->setPermissionsTeamId(2);

    expect($resolver->hasPermission(SpatieUser::query()->findOrFail($user->id), FakePermissionEnum::CanShowUsers->value))->toBeFalse();
});

it('does not serve preloaded organisation one permissions in organisation two', function (): void {
    $registrar = app(PermissionRegistrar::class);
    $registrar->setPermissionsTeamId(1);
    Permission::create(['name' => FakePermissionEnum::CanShowUsers->value, 'guard_name' => 'web']);
    $user = SpatieUser::query()->create(['email' => 'editor@example.com']);
    $user->givePermissionTo(FakePermissionEnum::CanShowUsers->value);

    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$user]);
    expect($resolver->hasPermission($user, FakePermissionEnum::CanShowUsers->value))->toBeTrue();

    $registrar->setPermissionsTeamId(2);
    expect($resolver->hasPermission($user, FakePermissionEnum::CanShowUsers->value))->toBeFalse();

    // No team selected: no team-scoped permission.
    $registrar->setPermissionsTeamId(null);
    expect($resolver->hasPermission($user, FakePermissionEnum::CanShowUsers->value))->toBeFalse();
});

/*
 * Spatie's stock team column is a bigint while user_groups.organisation_id is
 * a uuid. PostgreSQL refuses to compare them, and MySQL would coerce the UUID
 * to its leading digits.
 */
it('keeps a group of another organisation away from an integer team', function (): void {
    $this->app->bind(TeamContextContract::class, SpatieTeamContext::class);
    $this->app->forgetInstance(EloquentGroupRoleSource::class);
    $this->app->forgetInstance(EffectivePermissionResolver::class);
    $registrar = app(PermissionRegistrar::class);
    $registrar->setPermissionsTeamId(195);
    $permission = Permission::create(['name' => FakePermissionEnum::CanShowUsers->value, 'guard_name' => 'web']);
    $role = Role::create(['name' => 'team-editor', 'guard_name' => 'web', 'organisation_id' => 195]);
    $role->givePermissionTo($permission);
    $user = SpatieUser::query()->create(['email' => 'member@example.com']);
    $now = now('UTC')->format('Y-m-d H:i:s');
    // An unrelated organisation whose UUID starts with the digits 195.
    $groupId = DB::table('user_groups')->insertGetId([
        'public_id' => (string) Str::uuid7(), 'name' => 'other', 'organisation_id' => '195a4567-e89b-42d3-a456-426614174000',
        'is_instance' => false, 'created_at' => $now, 'updated_at' => $now,
    ]);
    DB::table('user_group_user')->insert(['user_group_id' => $groupId, 'user_id' => $user->id, 'created_at' => $now, 'updated_at' => $now]);
    DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => $role->id, 'created_at' => $now, 'updated_at' => $now]);

    expect(app(EffectivePermissionResolver::class)->hasPermission($user, FakePermissionEnum::CanShowUsers->value))->toBeFalse();

    // The other direction: the UUID organisation is current, the role is team 195's.
    $registrar->setPermissionsTeamId('195a4567-e89b-42d3-a456-426614174000');

    expect(app(EloquentGroupRoleSource::class)->roleIdsFor($user))->toBe([])
        ->and(fn () => UserGroup::query()->findOrFail($groupId)->roles()->attach($role->id))->toThrow(LogicException::class);
});
