<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\PermissionVocabularyContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\SuperAdminGuard;
use Qiick\Access\Testing\TrustApiGuardInConsole;
use Qiick\Access\Tests\Support\FakeAuthenticatable;
use Qiick\Access\Tests\Support\PermissionedFakeUser;
use Qiick\Access\Tests\Support\StaleRoleSuperAdmin;
use Spatie\Permission\PermissionRegistrar;

function activeUsersReturning(array $users, ?string $connectionName = null): ActiveUsersContract
{
    $builder = Mockery::mock(Builder::class);
    $builder->shouldReceive('getConnection')->andReturn(DB::connection($connectionName));
    $builder->shouldReceive('lockForUpdate')->andReturnSelf();
    $builder->shouldReceive('get')->andReturn(collect($users));
    $builder->shouldReceive('cursor')->andReturnUsing(static function () use ($users): Generator {
        foreach ($users as $user) {
            yield $user;
        }
    });

    $activeUsers = Mockery::mock(ActiveUsersContract::class);
    $activeUsers->shouldReceive('query')->andReturn($builder);

    return $activeUsers;
}

function resolverForGuardUsers(): EffectivePermissionResolver
{
    $roleCatalog = Mockery::mock(RoleCatalogContract::class);
    $roleCatalog->shouldReceive('superAdminRoleName')->andReturn('super-admin');

    $groupRoles = Mockery::mock(GroupRoleSourceContract::class);
    $groupRoles->shouldReceive('instanceRoleIdsFor')->andReturn([]);
    $groupRoles->shouldReceive('roleIdsFor')->andReturn([]);

    $vocabulary = Mockery::mock(PermissionVocabularyContract::class);
    $vocabulary->shouldReceive('all')->andReturn([]);
    $vocabulary->shouldReceive('isPermission')->andReturn(false);

    $teamContext = Mockery::mock(TeamContextContract::class);
    $teamContext->shouldReceive('currentId')->andReturn(null);

    $registrar = Mockery::mock(PermissionRegistrar::class);
    $registrar->teams = false;

    return new EffectivePermissionResolver(
        $roleCatalog,
        $groupRoles,
        $vocabulary,
        $teamContext,
        $registrar,
    );
}

it('allows only a super-admin actor to manage super-admins', function (): void {
    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $member = new PermissionedFakeUser(2, ['member']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([]));

    expect($guard->canManageSuperAdmins($admin))->toBeTrue()
        ->and($guard->canManageSuperAdmins($member))->toBeFalse()
        ->and($guard->canManageSuperAdmins(null))->toBeFalse();
});

it('protects a super-admin target from a non-super-admin actor', function (): void {
    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $member = new PermissionedFakeUser(2, ['member']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([]));

    expect($guard->isProtectedFrom($member, $admin))->toBeTrue()
        ->and($guard->isProtectedFrom($admin, $admin))->toBeFalse()
        ->and($guard->isProtectedFrom(null, $admin))->toBeTrue();
});

it('protects a super-admin target from an API actor whose owner is a super-admin', function (ActorKindEnum $kind): void {
    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([]));
    AccessContext::enter(new ActorContextData($kind, $admin));

    expect($guard->canManageSuperAdmins($admin))->toBeFalse()
        ->and($guard->isProtectedFrom($admin, $admin))->toBeTrue();
})->with([ActorKindEnum::ApiKey, ActorKindEnum::OAuthGrant, ActorKindEnum::PublicApi]);

it('honours the API guard signal even without a bound API context', function (): void {
    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([]));
    config(['access.api_guards' => ['token'], 'auth.defaults.guard' => 'token']);
    TrustApiGuardInConsole::enable();

    try {
        expect($guard->canManageSuperAdmins($admin))->toBeFalse();
    } finally {
        TrustApiGuardInConsole::disable();
    }
});

it('refuses super-admin authority when a different user is bound to the actor', function (): void {
    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([]));
    AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, new PermissionedFakeUser(2)));

    expect($guard->canManageSuperAdmins($admin))->toBeFalse();

    AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, new PermissionedFakeUser(1)));

    expect($guard->canManageSuperAdmins($admin))->toBeTrue();
});

it('rolls back and reports when a change would leave no active super-admin', function (): void {
    Schema::create('super_admin_guard_probe', function (Blueprint $table): void {
        $table->string('name')->primary();
    });

    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([$admin]));

    $wouldLeave = $guard->wouldLeaveNoActiveSuperAdmin(static function () use ($admin): void {
        DB::table('super_admin_guard_probe')->insert(['name' => 'demoted']);
        $admin->setRoleNames([]);
    });

    expect($wouldLeave)->toBeTrue()
        ->and(DB::table('super_admin_guard_probe')->count())->toBe(0);

    Schema::drop('super_admin_guard_probe');
});

it('rolls back on the connection of the active users, not the default one', function (): void {
    config(['database.connections.guard_users' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']]);
    Schema::connection('guard_users')->create('super_admin_guard_probe', function (Blueprint $table): void {
        $table->string('name')->primary();
    });

    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([$admin], 'guard_users'));

    $wouldLeave = $guard->wouldLeaveNoActiveSuperAdmin(static function () use ($admin): void {
        expect(DB::connection('guard_users')->transactionLevel())->toBe(1)
            ->and(DB::transactionLevel())->toBe(0);
        DB::connection('guard_users')->table('super_admin_guard_probe')->insert(['name' => 'demoted']);
        $admin->setRoleNames([]);
    });

    expect($wouldLeave)->toBeTrue()
        ->and(DB::connection('guard_users')->table('super_admin_guard_probe')->count())->toBe(0);

    DB::purge('guard_users');
});

it('commits when at least one active super-admin remains', function (): void {
    Schema::create('super_admin_guard_probe', function (Blueprint $table): void {
        $table->string('name')->primary();
    });

    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $other = new PermissionedFakeUser(2, ['super-admin']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([$admin, $other]));

    $wouldLeave = $guard->wouldLeaveNoActiveSuperAdmin(static function () use ($admin): void {
        DB::table('super_admin_guard_probe')->insert(['name' => 'kept']);
        $admin->setRoleNames([]);
    });

    expect($wouldLeave)->toBeFalse()
        ->and(DB::transactionLevel())->toBe(0)
        ->and(DB::table('super_admin_guard_probe')->count())->toBe(1);

    Schema::drop('super_admin_guard_probe');
});

it('does not refuse when there was never an active super-admin', function (): void {
    $member = new FakeAuthenticatable(3);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([$member]));

    $wouldLeave = $guard->wouldLeaveNoActiveSuperAdmin(static function (): void {});

    expect($wouldLeave)->toBeFalse();
});

it('re-throws after rolling back when the change fails', function (): void {
    Schema::create('super_admin_guard_probe', function (Blueprint $table): void {
        $table->string('name')->primary();
    });

    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([$admin]));

    expect(fn () => $guard->wouldLeaveNoActiveSuperAdmin(static function (): void {
        DB::table('super_admin_guard_probe')->insert(['name' => 'failed']);

        throw new RuntimeException('change failed');
    }))->toThrow(RuntimeException::class, 'change failed');

    expect(DB::table('super_admin_guard_probe')->count())->toBe(0);

    Schema::drop('super_admin_guard_probe');
});

it('skips non-authenticatable rows when counting active super-admins', function (): void {
    Schema::create('super_admin_guard_probe', function (Blueprint $table): void {
        $table->string('name')->primary();
    });

    $admin = new PermissionedFakeUser(1, ['super-admin']);
    // A non-Authenticatable row must not stop the scan (continue, not break).
    $guard = new SuperAdminGuard(
        resolverForGuardUsers(),
        activeUsersReturning([new stdClass, $admin]),
        app('db'),
    );

    $wouldLeave = $guard->wouldLeaveNoActiveSuperAdmin(static function () use ($admin): void {
        DB::table('super_admin_guard_probe')->insert(['name' => 'skip-non-auth']);
        $admin->setRoleNames([]);
    });

    expect($wouldLeave)->toBeTrue()
        ->and(DB::table('super_admin_guard_probe')->count())->toBe(0);

    Schema::drop('super_admin_guard_probe');
});

/**
 * A demotion written only to the database must still be seen on the
 * post-change recount even when getRoleNames() was warmed beforehand.
 */
it('detects a demotion when Spatie role names were warmed before the change', function (): void {
    Schema::create('super_admin_guard_probe', function (Blueprint $table): void {
        $table->string('name')->primary();
    });

    $admin = new StaleRoleSuperAdmin(1);
    $resolver = resolverForGuardUsers();
    expect($resolver->isSuperAdmin($admin))->toBeTrue();

    $guard = new SuperAdminGuard($resolver, activeUsersReturning([$admin]));

    $wouldLeave = $guard->wouldLeaveNoActiveSuperAdmin(static function () use ($admin): void {
        DB::table('super_admin_guard_probe')->insert(['name' => 'stale-demote']);
        $admin->demoteInDatabaseOnly();
    });

    expect($wouldLeave)->toBeTrue()
        ->and(DB::table('super_admin_guard_probe')->count())->toBe(0);

    Schema::drop('super_admin_guard_probe');
});
