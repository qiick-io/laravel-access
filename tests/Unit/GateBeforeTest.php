<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Access\Gate;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\GateBefore;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Tests\Support\FakePermissionEnum;
use Qiick\Access\Tests\Support\PermissionedFakeUser;
use Spatie\Permission\PermissionRegistrar;

beforeEach(function (): void {
    $roleCatalog = Mockery::mock(RoleCatalogContract::class);
    $roleCatalog->shouldReceive('superAdminRoleName')->andReturn('super-admin');

    $groupRoles = Mockery::mock(GroupRoleSourceContract::class);
    $groupRoles->shouldReceive('instanceRoleIdsFor')->andReturn([]);
    $groupRoles->shouldReceive('roleIdsFor')->andReturn([]);

    $teamContext = Mockery::mock(TeamContextContract::class);
    $teamContext->shouldReceive('currentId')->andReturn(null);

    $registrar = Mockery::mock(PermissionRegistrar::class);
    $registrar->teams = false;

    $this->app->instance(RoleCatalogContract::class, $roleCatalog);
    $this->app->instance(GroupRoleSourceContract::class, $groupRoles);
    $this->app->instance(TeamContextContract::class, $teamContext);
    $this->app->instance(PermissionRegistrar::class, $registrar);
    $this->app->forgetScopedInstances();
});

it('abstains when the Gate user is null', function (): void {
    expect(app(GateBefore::class)(null, FakePermissionEnum::CanShowUsers->value))->toBeNull();
});

it('abstains unconditionally for API actors even when they are super-admin (AC2)', function (): void {
    $user = new PermissionedFakeUser(1, ['super-admin']);
    AccessContext::enter(new ActorContextData(ActorKindEnum::ApiKey, $user, 'cred-1'));

    $gateBefore = new GateBefore;

    expect($gateBefore($user, FakePermissionEnum::CanShowUsers->value))->toBeNull()
        ->and($gateBefore($user, 'any-ability'))->toBeNull();
});

it('grants when a web actor is super-admin and no Policy argument is present', function (): void {
    $user = new PermissionedFakeUser(1, ['super-admin']);
    AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, $user));

    $gateBefore = new GateBefore;

    expect($gateBefore($user, 'any-ability'))->toBeTrue();
});

it('abstains for Policy-backed abilities so super-admin cannot pre-empt (AC3)', function (): void {
    $user = new PermissionedFakeUser(1, ['super-admin']);
    AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, $user));

    $gate = Mockery::mock(Gate::class);
    $gate->shouldReceive('getPolicyFor')->once()->with('App\\Models\\Post')->andReturn(new stdClass);
    $this->app->instance(Gate::class, $gate);

    $gateBefore = new GateBefore;

    expect($gateBefore($user, 'update', ['App\\Models\\Post']))->toBeNull();
});

it('grants a bare permission ability through the resolver for web actors', function (): void {
    $user = new PermissionedFakeUser(1, ['member'], [FakePermissionEnum::CanShowUsers->value]);
    AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, $user));

    $gateBefore = new GateBefore;

    expect($gateBefore($user, FakePermissionEnum::CanShowUsers->value))->toBeTrue();
});

it('never returns false', function (): void {
    $user = new PermissionedFakeUser(1, ['member'], []);
    AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, $user));

    $gateBefore = new GateBefore;

    expect($gateBefore($user, FakePermissionEnum::CanShowUsers->value))->toBeNull();
});

it('does not grant a permission when arguments are present even without a Policy', function (): void {
    $user = new PermissionedFakeUser(1, ['member'], [FakePermissionEnum::CanShowUsers->value]);
    AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, $user));

    $gate = Mockery::mock(Gate::class);
    $gate->shouldReceive('getPolicyFor')->once()->with('not-a-model')->andReturn(null);
    $this->app->instance(Gate::class, $gate);

    $gateBefore = new GateBefore;

    expect($gateBefore($user, FakePermissionEnum::CanShowUsers->value, ['not-a-model']))->toBeNull();
});
