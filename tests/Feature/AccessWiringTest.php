<?php

declare(strict_types=1);

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Laravel\Octane\Events\RequestReceived;
use Laravel\Octane\Events\RequestTerminated;
use Laravel\Octane\Events\TaskTerminated;
use Laravel\Octane\Events\TickTerminated;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\PermissionVocabularyContract;
use Qiick\Access\Contracts\PrincipalDirectoryContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\GateBefore;
use Qiick\Access\Http\Middleware\EnsureTwoFactorIsEnabledMiddleware;
use Qiick\Access\Laravel\AccessBootChecks;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Laravel\AccessServiceProvider;
use Qiick\Access\Laravel\ActorPayloadStamper;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
use Qiick\Access\Laravel\NoTeamContext;
use Qiick\Access\Laravel\ResourceAccessServiceProvider;
use Qiick\Access\Laravel\SpatieTeamQueueBoundary;
use Qiick\Access\Passwords\LegacyPasswordRehashService;
use Qiick\Access\Rules\CommonPasswordRule;
use Qiick\Access\SuperAdminGuard;
use Qiick\Access\Tests\Support\FakePermissionEnum;
use Qiick\Access\Tests\Support\SpatieUser;
use Spatie\Permission\Models\Permission;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

/*
 * What the service provider and the boot checks wire together. Each part has its own tests; these prove
 * that the package really calls, binds and listens to it.
 */

it('runs the legacy gate switch check as part of the boot checks', function (): void {
    config()->set('access.use_package_gate', false);

    expect(fn () => app(AccessBootChecks::class)->assert())->toThrow(RuntimeException::class, 'access.use_package_gate was removed in 1.0');
});

it('runs the connection name check as part of the boot checks', function (): void {
    config()->set('database.connections.'.config('database.default').'.name', 'other');

    expect(fn () => app(AccessBootChecks::class)->assert())->toThrow(RuntimeException::class, 'reports the name [other]');
});

it('refuses a resource grant switch that is not a boolean', function (string $key): void {
    config()->set("access.{$key}", 'false');

    expect(fn () => app(AccessBootChecks::class)->assertConfigValues(app(ConfigRepository::class)))
        ->toThrow(RuntimeException::class, "access.{$key} must be a boolean.");
})->with(['resource_grants.enabled', 'resource_grants.migrations', 'resource_grants.schedule']);

it('refuses a grant retention that is not an integer of at least one year', function (mixed $days): void {
    config()->set('access.resource_grants.prune_days', $days);

    expect(fn () => app(AccessBootChecks::class)->assertConfigValues(app(ConfigRepository::class)))
        ->toThrow(RuntimeException::class, 'access.resource_grants.prune_days must be an integer of at least 365.');
})->with(['one day short' => [364], 'a numeric string' => ['400'], 'a float' => [400.0], 'null' => [null]]);

it('accepts a grant retention of exactly one year', function (): void {
    config()->set('access.resource_grants.prune_days', 365);
    app(AccessBootChecks::class)->assertConfigValues(app(ConfigRepository::class));
})->throwsNoExceptions();

it('checks the connection options that follow a nested option', function (array $options, string $message): void {
    $default = config('database.default');
    config()->set("database.connections.{$default}", [...config("database.connections.{$default}"), ...$options]);

    expect(fn () => app(AccessBootChecks::class)->assertConnectionNamesMatchTheirKeys(app(ConfigRepository::class)))
        ->toThrow(RuntimeException::class, $message);
})->with([
    'a variant after another nested option' => [['options' => ['timeout' => [5]], 'read' => ['name' => 'other']], 'reports the name [other]'],
    'a nested name before a variant with its own nested options' => [['tenants' => ['name' => 'other'], 'read' => ['host' => ['127.0.0.1']]], "nests a 'name'"],
]);

describe('cached verdicts after role changes', function (): void {
    beforeEach(function (): void {
        config()->set('permission.teams', false);
        config()->set('auth.providers.users.model', SpatieUser::class);

        foreach (['model_has_permissions', 'model_has_roles', 'role_has_permissions', 'permissions', 'roles', 'users'] as $table) {
            Schema::dropIfExists($table);
        }

        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('email')->nullable();
        });
        (require dirname(__DIR__, 2).'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub')->up();
        app(PermissionRegistrar::class)->forgetCachedPermissions();
        Permission::create(['name' => FakePermissionEnum::CanShowUsers->value, 'guard_name' => 'web']);

        $groupRoles = Mockery::mock(GroupRoleSourceContract::class);
        $groupRoles->shouldReceive('instanceRoleIdsFor')->andReturn([]);
        $groupRoles->shouldReceive('roleIdsFor')->andReturn([]);
        $this->app->instance(GroupRoleSourceContract::class, $groupRoles);
        $this->app->forgetInstance(EffectivePermissionResolver::class);
    });

    it('forgets the cached permissions of a user who gets a role in the same request', function (): void {
        $permission = FakePermissionEnum::CanShowUsers->value;
        $viewers = Role::create(['name' => 'viewers', 'guard_name' => 'web']);
        $viewers->givePermissionTo($permission);
        $user = SpatieUser::query()->create(['email' => 'viewer@example.com']);
        $resolver = app(EffectivePermissionResolver::class);

        expect($resolver->hasPermission($user, $permission))->toBeFalse();

        $user->assignRole($viewers);

        expect($resolver->hasPermission($user, $permission))->toBeTrue();
    });

    it('drops the cached permissions of its holders when a role is deleted in the same request', function (): void {
        $permission = FakePermissionEnum::CanShowUsers->value;
        $viewers = Role::create(['name' => 'viewers', 'guard_name' => 'web']);
        $viewers->givePermissionTo($permission);
        $user = SpatieUser::query()->create(['email' => 'viewer@example.com']);
        $user->assignRole($viewers);
        $resolver = app(EffectivePermissionResolver::class);

        expect($resolver->hasPermission($user, $permission))->toBeTrue();

        $viewers->delete();

        expect($resolver->hasPermission($user, $permission))->toBeFalse();
    });

    it('drops cached verdicts when a role, a permission or the user itself is saved', function (Closure $change): void {
        $permission = FakePermissionEnum::CanShowUsers->value;
        $viewers = Role::create(['name' => 'viewers', 'guard_name' => 'web']);
        $user = SpatieUser::query()->create(['email' => 'viewer@example.com']);
        $user->assignRole($viewers);
        $resolver = app(EffectivePermissionResolver::class);

        expect($resolver->hasPermission($user, $permission))->toBeFalse();

        // Behind Eloquent's back, so only the change below can drop the verdict.
        DB::table('role_has_permissions')->insert(['role_id' => $viewers->getKey(), 'permission_id' => Permission::query()->sole()->getKey()]);
        app(PermissionRegistrar::class)->forgetCachedPermissions();

        expect($resolver->hasPermission($user, $permission))->toBeFalse();

        $change($viewers, $user);

        expect($resolver->hasPermission($user, $permission))->toBeTrue();
    })->with([
        'a saved role' => [fn (Role $role) => $role->update(['name' => 'readers'])],
        'a saved permission' => [fn () => Permission::create(['name' => 'another', 'guard_name' => 'web'])],
        'a saved user' => [fn (Role $role, SpatieUser $user) => $user->update(['email' => 'reader@example.com'])],
    ]);
});

it('gives each request its own instance of what holds request state', function (string $service): void {
    app()->bind(ActiveUsersContract::class, fn () => Mockery::mock(ActiveUsersContract::class));
    $first = app($service);

    expect(app($service))->toBe($first);

    app()->forgetScopedInstances();

    expect(app($service))->not->toBe($first);
})->with([
    AccessContext::class,
    SpatieTeamQueueBoundary::class,
    ActorResolverContract::class,
    EloquentGroupRoleSource::class,
    EffectivePermissionResolver::class,
    EnsureTwoFactorIsEnabledMiddleware::class,
    SuperAdminGuard::class,
    LegacyPasswordRehashService::class,
]);

it('shares one instance of what holds no request state', function (string $service): void {
    $first = app($service);
    app()->forgetScopedInstances();

    expect(app($service))->toBe($first);
})->with([
    ActorPayloadStamper::class,
    NoTeamContext::class,
    PermissionVocabularyContract::class,
    GateBefore::class,
    PrincipalDirectoryContract::class,
    AccessBootChecks::class,
    CommonPasswordRule::class,
]);

it('registers the resource grants only when they are switched on', function (): void {
    $provider = new AccessServiceProvider(app());
    $provider->register();

    expect(app()->getProviders(ResourceAccessServiceProvider::class))->toBe([]);

    config()->set('access.resource_grants.enabled', true);

    // Its own boot check answers: this app binds no resource registry.
    expect($provider->register(...))->toThrow(RuntimeException::class, 'Resource grants require a product binding');
});

it('forgets the actor and the cached verdicts around every Octane request, task and tick', function (string $event): void {
    require_once dirname(__DIR__).'/Support/OctaneEvents.php';
    (new AccessServiceProvider(app()))->boot();
    $user = new SpatieUser;
    AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, $user));
    // Every flush leaves a new marker, so a read in progress notices it.
    $flushMarker = fn (): ?object => (new ReflectionProperty(EffectivePermissionResolver::class, 'invalidationMarker'))->getValue(app(EffectivePermissionResolver::class));
    $markerBefore = $flushMarker();

    expect(AccessContext::current())->not->toBeNull();

    event(new $event);

    expect(AccessContext::current())->toBeNull()
        ->and($flushMarker())->not->toBe($markerBefore);
})->with([RequestReceived::class, RequestTerminated::class, TaskTerminated::class, TickTerminated::class]);
