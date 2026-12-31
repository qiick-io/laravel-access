<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;
use Qiick\Access\Laravel\AccessServiceProvider;

/*
 * The group tables reference Spatie's roles table, and Spatie's published
 * migration carries the date of publishing.
 */

pest()->group('engines');

const ROLES_GUARD_MIGRATION = '2026_11_22_115900_require_roles_table_for_user_groups';

beforeEach(function (): void {
    // A directory of its own: cleanup must delete this path, never database_path().
    // Pest still runs afterEach when Testbench setup fails, and database_path()
    // is then the shared app, whose migrations directory every later mutant needs.
    $this->previousDatabasePath = database_path();
    $this->publishPath = sys_get_temp_dir().'/access-install-'.Str::uuid();
    $this->app->useDatabasePath($this->publishPath);
    File::ensureDirectoryExists(database_path('migrations'));
    (new AccessServiceProvider($this->app))->boot();
    Schema::dropIfExists('access_locks');
    Schema::create('users', static fn (Blueprint $table) => $table->id());
});

afterEach(function (): void {
    $publishPath = $this->publishPath ?? null;
    $previousDatabasePath = $this->previousDatabasePath ?? null;

    if (is_string($previousDatabasePath) && isset($this->app)) {
        $this->app->useDatabasePath($previousDatabasePath);
    }

    if (is_string($publishPath)) {
        File::deleteDirectory($publishPath);
    }

    foreach (['principals', 'user_group_role', 'user_group_user', 'user_groups', 'access_locks', 'model_has_permissions',
        'model_has_roles', 'role_has_permissions', 'permissions', 'roles', 'users', 'migrations'] as $table) {
        Schema::dropIfExists($table);
    }
});

function permissionMigrationStub(): string
{
    return dirname(__DIR__, 2).'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
}

it('installs on every engine with the permission migration published by the package tag', function (): void {
    (new AccessServiceProvider($this->app))->boot();
    $this->artisan('vendor:publish', ['--tag' => 'access-permission-migrations'])->assertSuccessful();

    expect(array_map(basename(...), File::glob(database_path('migrations/*'))))->toBe(['2026_11_22_000000_create_permission_tables.php'])
        ->and(file_get_contents(database_path('migrations/2026_11_22_000000_create_permission_tables.php')))->toBe(file_get_contents(permissionMigrationStub()))
        ->and($this->previousDatabasePath.'/migrations/.gitkeep')->toBeFile();

    $this->artisan('migrate')->assertSuccessful();

    expect(Schema::hasTable('user_group_role'))->toBeTrue()
        ->and(DB::table('migrations')->orderBy('id')->limit(3)->pluck('migration')->all())->toBe([
            '2026_11_22_000000_create_permission_tables',
            ROLES_GUARD_MIGRATION,
            '2026_11_22_120000_create_user_groups_tables',
        ]);
});

it('keeps a permission migration the product already published', function (): void {
    copy(permissionMigrationStub(), database_path('migrations/2026_08_01_000001_create_permission_tables.php'));
    (new AccessServiceProvider($this->app))->boot();
    $this->artisan('vendor:publish', ['--tag' => 'access-permission-migrations'])->assertSuccessful();

    expect(array_map(basename(...), File::glob(database_path('migrations/*'))))->toBe(['2026_08_01_000001_create_permission_tables.php'])
        ->and($this->previousDatabasePath.'/migrations/.gitkeep')->toBeFile();
});

it('leaves the permission migration to Spatie when everything is published at once', function (): void {
    (new AccessServiceProvider($this->app))->boot();
    // The paths of `vendor:publish --all`, which would also write config into the shared test app.
    $permissionMigrations = array_filter(ServiceProvider::pathsToPublish(), static fn (string $path): bool => str_ends_with($path, '_create_permission_tables.php'));

    expect($permissionMigrations)->toHaveCount(1)
        ->and(array_values($permissionMigrations)[0])->not->toContain('2026_11_22_000000');
});

it('stops before creating group tables when the permission migration sorts later', function (): void {
    $late = database_path('migrations/2026_12_23_000000_create_permission_tables.php');
    copy(permissionMigrationStub(), $late);

    if (DB::connection()->getDriverName() === 'sqlite') {
        // SQLite resolves the foreign key once the roles table exists.
        $this->artisan('migrate')->assertSuccessful();

        return;
    }

    // A dry run cannot see tables, so it must not report them as missing.
    $this->artisan('migrate', ['--pretend' => true])->assertSuccessful();

    expect(fn () => $this->artisan('migrate')->run())->toThrow(RuntimeException::class, 'The [roles] table must exist before')
        ->and(Schema::hasTable('user_groups'))->toBeFalse();

    // The named fix, on the same database.
    rename($late, database_path('migrations/2026_11_22_000000_create_permission_tables.php'));
    $this->artisan('migrate')->assertSuccessful();

    expect(Schema::hasTable('user_group_role'))->toBeTrue();
});

it('only records the new migration on an installation of an earlier release candidate', function (): void {
    copy(permissionMigrationStub(), database_path('migrations/2026_08_01_000001_create_permission_tables.php'));
    $this->artisan('migrate')->assertSuccessful();
    // The state rc.6 and rc.7 leave: the same schema, without the new row.
    DB::table('migrations')->where('migration', ROLES_GUARD_MIGRATION)->delete();
    $now = now('UTC')->format('Y-m-d H:i:s');
    DB::table('user_groups')->insert(['public_id' => (string) Str::uuid7(), 'name' => 'kept', 'created_at' => $now, 'updated_at' => $now]);

    $this->artisan('migrate')->assertSuccessful();

    expect(DB::table('migrations')->where('migration', ROLES_GUARD_MIGRATION)->count())->toBe(1)
        ->and(DB::table('user_groups')->pluck('name')->all())->toBe(['kept']);

    // Rolling the new batch back leaves the group tables alone.
    $this->artisan('migrate:rollback')->assertSuccessful();

    expect(DB::table('user_groups')->pluck('name')->all())->toBe(['kept']);
});
