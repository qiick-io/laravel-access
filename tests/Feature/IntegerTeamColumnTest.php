<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Laravel\AccessSchema;
use Qiick\Access\Laravel\AccessSchemaService;
use Qiick\Access\Laravel\SpatieTeamContext;
use Qiick\Access\Tests\Support\FakePermissionEnum;
use Qiick\Access\Tests\Support\SpatieUser;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

/*
 * Spatie's stock team column is a bigint; the package's organisations are
 * UUIDs. access:check refuses the pair, and AccessSchema converts it.
 */

pest()->group('engines', 'schema-validation');

beforeEach(function (): void {
    config()->set('permission.teams', true);
    config()->set('permission.column_names.team_foreign_key', 'organisation_id');
    config()->set('auth.providers.users.model', SpatieUser::class);
    config()->set('hashing.argon', ['memory' => 19456, 'threads' => 1, 'time' => 2]);
    $this->app->singleton(TeamContextContract::class, SpatieTeamContext::class);

    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email')->nullable();
    });
    Schema::create('organisations', function (Blueprint $table): void {
        $table->id();
        $table->uuid('public_id')->nullable();
    });
    (require dirname(__DIR__, 2).'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub')->up();
    Schema::dropIfExists('access_locks');
    $this->artisan('migrate')->assertSuccessful();

    (new ReflectionProperty(Model::class, 'guardableColumns'))->setValue(null, []);
    $registrar = app(PermissionRegistrar::class);
    $registrar->teams = true;
    $registrar->teamsKey = 'organisation_id';
    $registrar->forgetCachedPermissions();
});

afterEach(function (): void {
    app(PermissionRegistrar::class)->setPermissionsTeamId(null);

    foreach (['principals', 'user_group_role', 'user_group_user', 'user_groups', 'access_locks', 'model_has_permissions',
        'model_has_roles', 'role_has_permissions', 'permissions', 'roles', 'organisations', 'users', 'migrations'] as $table) {
        Schema::dropIfExists($table);
    }
});

/**
 * An editor in each of two organisations, and a direct permission in the first.
 *
 * @return array{SpatieUser, string, string} the user and both organisation UUIDs
 */
function editorInTwoIntegerTeams(): array
{
    // Team 195 and a UUID that starts with the same digits.
    $uuids = [7 => (string) Str::uuid7(), 195 => '195a4567-e89b-42d3-a456-426614174000'];
    $user = SpatieUser::query()->create(['email' => 'editor@example.test']);
    Permission::create(['name' => FakePermissionEnum::CanShowUsers->value, 'guard_name' => 'web']);
    Permission::create(['name' => FakePermissionEnum::CanEditUsers->value, 'guard_name' => 'web']);
    Role::create(['name' => 'super-admin', 'guard_name' => 'web', 'organisation_id' => null]);

    foreach ($uuids as $id => $uuid) {
        DB::table('organisations')->insert(['id' => $id, 'public_id' => $uuid]);
        app(PermissionRegistrar::class)->setPermissionsTeamId($id);
        $role = Role::create(['name' => 'editor', 'guard_name' => 'web', 'organisation_id' => $id]);
        $role->givePermissionTo(FakePermissionEnum::CanShowUsers->value);
        $user->unsetRelations()->assignRole($role);
    }

    app(PermissionRegistrar::class)->setPermissionsTeamId(7);
    $user->unsetRelations()->givePermissionTo(FakePermissionEnum::CanEditUsers->value);

    return [$user, $uuids[7], $uuids[195]];
}

it('refuses integer team columns in access:check until they are converted', function (): void {
    [$user, $first, $second] = editorInTwoIntegerTeams();
    $isSqlite = DB::connection()->getDriverName() === 'sqlite';
    $problems = app(AccessSchemaService::class)->teamKeyProblems(Schema::getFacadeRoot());

    expect($problems)->toHaveCount($isSqlite ? 0 : 3);

    if (! $isSqlite) {
        $this->artisan('access:check')->expectsOutput($problems[0])->assertFailed();
        config()->set('permission.teams', false);
        expect(app(AccessSchemaService::class)->teamKeyProblems(Schema::getFacadeRoot()))->toBe([]);
        config()->set('permission.teams', true);
    }

    $cacheKey = config()->string('permission.cache.key');
    app(PermissionRegistrar::class)->getPermissions();
    expect(Cache::has($cacheKey))->toBeTrue();

    AccessSchema::convertTeamKeysToUuid('organisations');

    // Spatie's cached roles still carried the integer teams.
    expect(Cache::has($cacheKey))->toBeFalse()
        ->and(DB::table('roles')->orderBy('id')->pluck('organisation_id')->all())->toBe([null, $first, $second])
        ->and(DB::table('model_has_roles')->orderBy('role_id')->pluck('organisation_id')->all())->toBe([$first, $second])
        ->and(DB::table('model_has_permissions')->pluck('organisation_id')->all())->toBe([$first])
        ->and(app(AccessSchemaService::class)->teamKeyProblems(Schema::getFacadeRoot()))->toBe([]);
    $this->artisan('access:check')->assertSuccessful();

    foreach (['roles' => true, 'model_has_roles' => false, 'model_has_permissions' => false] as $table => $isNullable) {
        $column = array_column(Schema::getColumns($table), null, 'name')['organisation_id'];
        expect($column['nullable'])->toBe($isNullable);

        if (! $isSqlite) {
            expect($column['type'])->toBe(array_column(Schema::getColumns('user_groups'), 'type', 'name')['organisation_id']);
        }
    }

    // The same permissions, now under the UUID of each organisation.
    $resolver = app(EffectivePermissionResolver::class);
    $teams = app(TeamContextContract::class);
    $teams->switchTo($first);
    expect($resolver->permissionsFor($user))->toBe([FakePermissionEnum::CanEditUsers->value, FakePermissionEnum::CanShowUsers->value]);
    $teams->switchTo($second);
    expect($resolver->permissionsFor($user))->toBe([FakePermissionEnum::CanShowUsers->value]);

    // Repeating it, as after an interrupted run, changes nothing.
    AccessSchema::convertTeamKeysToUuid('organisations');
    expect(DB::table('roles')->orderBy('id')->pluck('organisation_id')->all())->toBe([null, $first, $second]);
});

it('changes nothing when a team has no UUID of its own', function (array $organisation): void {
    editorInTwoIntegerTeams();
    $organisation === [] ? DB::table('organisations')->where('id', 195)->delete()
        : DB::table('organisations')->where('id', 195)->update($organisation === ['copy'] ? ['public_id' => DB::table('organisations')->where('id', 7)->value('public_id')] : $organisation);
    $type = array_column(Schema::getColumns('roles'), 'type', 'name')['organisation_id'];

    expect(fn () => AccessSchema::convertTeamKeysToUuid('organisations'))->toThrow(RuntimeException::class, 'no team column was changed')
        ->and(DB::table('roles')->orderBy('id')->pluck('organisation_id')->all())->toBe([null, 7, 195])
        ->and(array_column(Schema::getColumns('roles'), 'type', 'name')['organisation_id'])->toBe($type);
})->with([
    'missing organisation' => [[]],
    'organisation without a UUID' => [['public_id' => null]],
    'UUID shared with another organisation' => [['copy']],
]);

it('accepts integer teams next to integer organisations', function (): void {
    Schema::drop('user_group_role');
    Schema::drop('user_group_user');
    Schema::drop('user_groups');

    expect(app(AccessSchemaService::class)->teamKeyProblems(Schema::getFacadeRoot()))->toBe([]);

    Schema::create('user_groups', function (Blueprint $table): void {
        $table->id();
        $table->unsignedBigInteger('organisation_id')->nullable();
    });

    expect(app(AccessSchemaService::class)->teamKeyProblems(Schema::getFacadeRoot()))->toBe([]);
});
