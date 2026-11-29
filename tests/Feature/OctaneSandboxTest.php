<?php

declare(strict_types=1);

use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\LegacyGateBeforeContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Laravel\GateBeforeSelector;
use Qiick\Access\Laravel\SpatieTeamContext;
use Qiick\Access\Tests\Support\SpatieUser;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

/*
 * #69: under Octane each request runs in a clone of the boot container (the
 * sandbox). GateBefore and the provider's listeners must use the container
 * of the current request, not the boot container they were registered with.
 * Simulated as Octane does it: clone, set as the container and facade root,
 * forget scoped instances.
 */

beforeEach(function (): void {
    config()->set('permission.teams', false);
    config()->set('auth.providers.users.model', SpatieUser::class);

    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email')->nullable();
    });

    /** @var Migration $migration */
    $migration = require dirname(__DIR__, 2).'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
    $migration->up();
    app(PermissionRegistrar::class)->forgetCachedPermissions();

    $noGroups = Mockery::mock(GroupRoleSourceContract::class);
    $noGroups->shouldReceive('roleIdsFor', 'instanceRoleIdsFor')->andReturn([]);
    // Scoped, as the package binds it: the sandbox rebuilds it from this.
    app()->scoped(GroupRoleSourceContract::class, fn (): GroupRoleSourceContract => $noGroups);
    app()->forgetInstance(EffectivePermissionResolver::class);

    Role::create(['name' => 'super-admin', 'guard_name' => 'web']);
});

afterEach(function (): void {
    Container::setInstance($this->app);
    Facade::setFacadeApplication($this->app);

    foreach (['model_has_permissions', 'model_has_roles', 'role_has_permissions', 'permissions', 'roles', 'users'] as $table) {
        Schema::dropIfExists($table);
    }
});

function enterOctaneSandbox(): Container
{
    $sandbox = clone app();
    Container::setInstance($sandbox);
    Facade::setFacadeApplication($sandbox);
    Facade::clearResolvedInstances();
    $sandbox->forgetScopedInstances();

    return $sandbox;
}

it('clears the resolver of the request when a role is detached in the sandbox', function (): void {
    $user = SpatieUser::query()->create(['email' => 'admin@example.com']);
    $user->assignRole('super-admin');

    $sandbox = enterOctaneSandbox();
    $resolver = $sandbox->make(EffectivePermissionResolver::class);
    expect($resolver->isSuperAdmin($user))->toBeTrue();

    $user->removeRole('super-admin');

    expect($resolver->isSuperAdmin($user))->toBeFalse();
});

it('lets GateBefore read the resolver of the request, not the boot container', function (): void {
    $user = SpatieUser::query()->create(['email' => 'admin@example.com']);
    $user->assignRole('super-admin');

    enterOctaneSandbox();
    expect(app(Gate::class)->forUser($user)->allows('anything'))->toBeTrue();

    // A product write the package sees no event for, followed by the
    // documented forget() on the request's resolver.
    $user->roles()->detach();
    app(EffectivePermissionResolver::class)->forget($user);

    expect(app(Gate::class)->forUser($user)->allows('anything'))->toBeFalse();
});

it('lets a team switch clear the resolver of the request, with an adapter built at boot', function (): void {
    // Codex review of #75: adoption binds the adapter as a singleton.
    app()->singleton(TeamContextContract::class, fn () => app(SpatieTeamContext::class));
    app(TeamContextContract::class);
    $user = SpatieUser::query()->create(['email' => 'admin@example.com']);
    $user->assignRole('super-admin');

    $sandbox = enterOctaneSandbox();
    $resolver = $sandbox->make(EffectivePermissionResolver::class);
    expect($resolver->isSuperAdmin($user))->toBeTrue();

    $user->roles()->detach();
    $sandbox->make(TeamContextContract::class)->switchTo(null);

    expect($resolver->isSuperAdmin($user))->toBeFalse();
});

it('resolves the legacy Gate of the request, not the boot container', function (): void {
    config()->set('access.use_package_gate', false);
    $legacy = fn (bool $verdict): LegacyGateBeforeContract => new class($verdict) implements LegacyGateBeforeContract
    {
        public function __construct(private readonly bool $verdict) {}

        public function decide(?Authenticatable $user, string $ability, array $arguments = []): ?bool
        {
            return $this->verdict;
        }
    };
    app()->instance(LegacyGateBeforeContract::class, $legacy(true));
    $gate = app(Gate::class);
    $gate->before(app(GateBeforeSelector::class)->callback());
    $user = SpatieUser::query()->create(['email' => 'user@example.com']);

    $sandbox = enterOctaneSandbox();
    $sandbox->instance(LegacyGateBeforeContract::class, $legacy(false));

    expect($gate->forUser($user)->allows('anything'))->toBeFalse();
});
