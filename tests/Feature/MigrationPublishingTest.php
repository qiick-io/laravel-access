<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\PerimeterActorResolverContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Contracts\ResourceRoleDelegationContract;
use Qiick\Access\Laravel\AccessServiceProvider;
use Qiick\Access\Laravel\ResourceAccessServiceProvider;
use Qiick\Access\Resources\ResourceRegistryService;
use Qiick\Access\Tests\Support\Resources\PerimeterRoleFixtureUser;

it('keeps published migration identities across a mixed install and subsequent publishes', function (): void {
    // A directory of its own: a file left in the shared Testbench app would break every later test process.
    $previousDatabasePath = database_path();
    $publishPath = sys_get_temp_dir().'/access-publish-'.Str::uuid();
    $this->app->useDatabasePath($publishPath);
    config()->set('database.migrations.update_date_on_publish', true);
    config()->set('auth.providers.users.model', PerimeterRoleFixtureUser::class);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([]));

    foreach ([ActiveUsersContract::class, PerimeterActorResolverContract::class,
        ResourceGrantGovernanceContract::class, ResourceRoleDelegationContract::class] as $contract) {
        $this->app->instance($contract, Mockery::mock($contract));
    }

    (new AccessServiceProvider($this->app))->boot();
    (new ResourceAccessServiceProvider($this->app))->boot();
    $core = [
        '2026_11_22_115900_require_roles_table_for_user_groups',
        '2026_11_22_120000_create_user_groups_tables',
        '2026_11_24_100000_create_principals_table',
        '2026_12_01_000000_create_access_locks_table',
    ];
    $resources = '2026_12_02_000000_create_resource_grants_tables';
    $migrationNames = static fn (): array => DB::table('migrations')->orderBy('id')->pluck('migration')->all();
    $publishedNames = static fn (): array => array_map(static fn (string $file): string => basename($file, '.php'),
        File::glob(database_path('migrations/*.php')));

    try {
        Schema::dropIfExists('access_locks');
        Schema::create('users', static fn (Blueprint $table) => $table->id());
        Schema::create('roles', static function (Blueprint $table): void {
            $table->id();
            $table->uuid('public_id')->nullable()->unique();
        });
        $existingRolePublicId = (string) Str::uuid7();
        DB::table('roles')->insert([
            ['id' => 1, 'public_id' => $existingRolePublicId],
            ['id' => 2, 'public_id' => null],
        ]);

        $this->artisan('vendor:publish', ['--tag' => 'access-migrations'])->assertSuccessful();
        expect($publishedNames())->toBe($core)
            ->and($previousDatabasePath.'/migrations/.gitkeep')->toBeFile();

        // The resource migration still comes from the package and has foreign
        // keys to the published group and principal tables.
        $this->artisan('migrate')->assertSuccessful();
        expect($migrationNames())->toBe([...$core, $resources])
            ->and(Schema::hasTable('resource_grant_terms'))->toBeTrue();
        $rolePublicIds = static fn (): array => DB::table('roles')->orderBy('id')->pluck('public_id')->all();
        $migratedPublicIds = $rolePublicIds();
        expect($migratedPublicIds)->toHaveCount(2)
            ->and($migratedPublicIds[0])->toBe($existingRolePublicId)
            ->and(Str::isUuid($migratedPublicIds[1]))->toBeTrue()
            ->and($migratedPublicIds[1])->not->toBe($existingRolePublicId);

        $this->artisan('vendor:publish', ['--tag' => 'access-resource-migrations'])->assertSuccessful();
        expect($publishedNames())->toBe([...$core, $resources]);
        $this->artisan('migrate')->expectsOutputToContain('Nothing to migrate')->assertSuccessful();
        expect($migrationNames())->toBe([...$core, $resources])
            ->and($rolePublicIds())->toBe($migratedPublicIds);
    } finally {
        $this->app->useDatabasePath($previousDatabasePath);
        File::deleteDirectory($publishPath);

        foreach (['resource_grant_terms', 'resource_grant_source_slots', 'resource_grant_epochs', 'resource_grant_registry',
            'resource_grants', 'principals', 'user_group_role', 'user_group_user', 'user_groups', 'access_locks',
            'roles', 'users', 'migrations'] as $table) {
            Schema::dropIfExists($table);
        }
    }
})->group('engines');
