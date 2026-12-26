<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\Query\Grammars\SQLiteGrammar;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\ListsAllGroupRolesContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Events\SuperAdminBypassWithheldEvent;
use Qiick\Access\ExclusiveSuperAdmin;
use Qiick\Access\ExclusiveSuperAdminException;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Laravel\ActorPayloadStamper;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
use Qiick\Access\Principals\Principal;
use Qiick\Access\SuperAdminGuard;
use Qiick\Access\Tests\Support\FakePermissionEnum;
use Qiick\Access\Tests\Support\SpatieUser;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

/*
 * Decision 2026-11-26 and Excubia #474: super-admin stands alone on every write
 * path, not only behind the product's role form (Spatie CLI, OIDC role sync, API).
 */

beforeEach(function (): void {
    config()->set('permission.teams', false);
    config()->set('auth.providers.users.model', SpatieUser::class);

    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email')->nullable();
        $table->string('public_id')->nullable();
    });

    /** @var Migration $migration */
    $migration = require dirname(__DIR__, 2).'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
    $migration->up();

    app(PermissionRegistrar::class)->forgetCachedPermissions();

    foreach (['super-admin', 'admin', 'reader'] as $name) {
        Role::create(['name' => $name, 'guard_name' => 'web']);
    }

    groupRolesAre();
});

afterEach(function (): void {
    foreach (['user_group_role', 'user_group_user', 'user_groups', 'model_has_permissions', 'model_has_roles', 'role_has_permissions', 'permissions', 'roles', 'users'] as $table) {
        Schema::dropIfExists($table);
    }
});

function exclusiveUser(string ...$roles): SpatieUser
{
    $user = SpatieUser::query()->create(['email' => uniqid().'@example.com']);
    $user->roles()->attach(Role::query()->whereIn('name', $roles)->pluck('id'));

    return $user;
}

function directRoles(SpatieUser $user): array
{
    return $user->fresh()->getRoleNames()->sort()->values()->all();
}

/** Group roles: $instance from instance groups, $elsewhere from another organisation's group. */
function groupRolesAre(array $instance = [], array $elsewhere = []): void
{
    $ids = fn (array $names): array => Role::query()->whereIn('name', $names)->pluck('id')->all();
    $groupRoles = Mockery::mock(GroupRoleSourceContract::class, ListsAllGroupRolesContract::class);
    $groupRoles->shouldReceive('roleIdsFor', 'instanceRoleIdsFor')->andReturn($ids($instance));
    $groupRoles->shouldReceive('allRoleIdsFor')->andReturn($ids([...$instance, ...$elsewhere]));
    app()->scoped(GroupRoleSourceContract::class, fn (): GroupRoleSourceContract => $groupRoles);
    app()->forgetScopedInstances();
}

function writeRoles(SpatieUser $user, Closure $write): void
{
    app(ExclusiveSuperAdmin::class)->write($user, $write);
}

it('rolls a refused sync back to the roles held before, without a caller transaction', function (): void {
    // Codex review of #74: Spatie detaches the old roles before it attaches.
    $user = exclusiveUser('reader');

    expect(fn () => writeRoles($user, fn () => $user->syncRoles(['super-admin', 'reader'])))->toThrow(ExclusiveSuperAdminException::class)
        ->and(directRoles($user))->toBe(['reader']);
});

it('refuses another role for a super-admin and keeps roles named again', function (): void {
    $user = exclusiveUser('super-admin');

    expect(fn () => writeRoles($user, fn () => $user->assignRole('super-admin', 'admin')))->toThrow(ExclusiveSuperAdminException::class)
        ->and(directRoles($user))->toBe(['super-admin']);
});

it('commits a valid write', function (): void {
    $user = exclusiveUser('reader');

    writeRoles($user, fn () => $user->syncRoles(['super-admin']));

    expect(directRoles($user))->toBe(['super-admin']);
});

it('refuses to write while the connection reads uncommitted changes, as the guard does', function (): void {
    if (DB::connection()->getDriverName() !== 'sqlite') {
        $this->markTestSkipped('The pragma is SQLite only; the engine group covers the other isolation levels.');
    }

    $user = exclusiveUser('reader');
    $hasWriteRun = false;
    DB::statement('pragma read_uncommitted = 1');

    try {
        expect(fn () => writeRoles($user, function () use (&$hasWriteRun): void {
            $hasWriteRun = true;
        }))->toThrow(LogicException::class, 'at isolation level [read uncommitted]');
    } finally {
        DB::statement('pragma read_uncommitted = 0');
    }

    expect($hasWriteRun)->toBeFalse();
});

it('takes the super-admin mutex, so a guard with an older snapshot fails closed', function (): void {
    $user = exclusiveUser('reader');
    $version = static fn (): int => (int) DB::table('access_locks')->where('name', 'super_admin')->value('version');
    $before = $version();

    writeRoles($user, fn () => $user->syncRoles(['admin']));

    expect($version())->toBe($before + 1);
});

it('counts the group roles of every organisation', function (): void {
    $user = exclusiveUser('super-admin');
    groupRolesAre(elsewhere: ['reader']);

    expect(fn () => app(ExclusiveSuperAdmin::class)->assertHeldAlone($user))->toThrow(ExclusiveSuperAdminException::class);
});

it('refuses a group write that gives a member super-admin next to direct roles', function (): void {
    $user = exclusiveUser('reader');
    // The group source as the product's group write inside write() leaves it.
    groupRolesAre(instance: ['super-admin']);

    expect(fn () => writeRoles($user, fn (): null => null))->toThrow(ExclusiveSuperAdminException::class);
});

it('withholds the bypass from a mixed holder that skipped write(), and reports it', function (): void {
    // permission:assign-role or a raw attach: fail-closed on read.
    Event::fake([SuperAdminBypassWithheldEvent::class]);
    $user = exclusiveUser('super-admin', 'reader');
    $publicId = (string) Str::uuid();
    $user->forceFill(['public_id' => $publicId])->save();
    $resolver = app(EffectivePermissionResolver::class);

    expect($resolver->isSuperAdmin($user))->toBeFalse()
        ->and($resolver->isDirectSuperAdmin($user))->toBeFalse()
        ->and($resolver->hasPermission($user, FakePermissionEnum::CanShowUsers->value))->toBeFalse()
        ->and($resolver->holdsMixedSuperAdmin($user))->toBeTrue();
    Event::assertDispatched(SuperAdminBypassWithheldEvent::class, fn (SuperAdminBypassWithheldEvent $event): bool => $event->userPublicId === $publicId);
});

it('reports a withheld bypass without exposing a non-public user identifier', function (?string $publicId): void {
    Event::fake([SuperAdminBypassWithheldEvent::class]);
    $user = exclusiveUser('super-admin', 'reader');
    $user->forceFill(['public_id' => $publicId])->save();

    expect(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeFalse();
    Event::assertDispatched(SuperAdminBypassWithheldEvent::class, fn (SuperAdminBypassWithheldEvent $event): bool => $event->userPublicId === null);
})->with([
    'absent' => [null],
    'not a UUID' => ['private-identifier'],
]);

it('reports a withheld bypass for a non-Eloquent user without a public identifier', function (): void {
    Event::fake([SuperAdminBypassWithheldEvent::class]);
    groupRolesAre(instance: ['super-admin', 'reader']);
    $user = new GenericUser(['id' => 42]);

    expect(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeFalse();
    Event::assertDispatched(SuperAdminBypassWithheldEvent::class, fn (SuperAdminBypassWithheldEvent $event): bool => $event->userPublicId === null);
});

it('withholds the bypass for an ordinary role in another team as well', function (): void {
    $user = exclusiveUser('super-admin');
    groupRolesAre(elsewhere: ['reader']);

    expect(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeFalse();
});

it('keeps the bypass of a super-admin who holds nothing else', function (): void {
    $user = exclusiveUser('super-admin');

    expect(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeTrue()
        ->and(app(EffectivePermissionResolver::class)->isDirectSuperAdmin($user))->toBeTrue();
});

it('decides on role names case-insensitively', function (): void {
    $service = app(ExclusiveSuperAdmin::class);

    expect($service->breaks(['Super-Admin', 'reader']))->toBeTrue()
        ->and($service->breaks(['super-admin', 'SUPER-ADMIN']))->toBeFalse()
        ->and($service->breaks(['admin', 'reader']))->toBeFalse()
        ->and($service->breaks([]))->toBeFalse();
});

it('names the user in the exception', function (): void {
    expect(ExclusiveSuperAdminException::forUser(exclusiveUser())->getMessage())->toContain('User [1]');
});

function bindActiveUsers(): void
{
    $users = Mockery::mock(ActiveUsersContract::class);
    $users->shouldReceive('query')->andReturnUsing(static fn () => SpatieUser::query());
    app()->instance(ActiveUsersContract::class, $users);
    app()->forgetScopedInstances();
}

it('keeps a mixed holder out of an ordinary admin\'s reach', function (): void {
    // Codex re-check of #74: protection follows the assignment, not the bypass.
    bindActiveUsers();
    $mixed = exclusiveUser('super-admin', 'reader');
    $admin = exclusiveUser('admin');

    expect(app(SuperAdminGuard::class)->isProtectedFrom($admin, $mixed))->toBeTrue()
        ->and(app(SuperAdminGuard::class)->isProtectedFrom($admin, exclusiveUser('reader')))->toBeFalse();
});

it('refuses an ordinary admin who turns a mixed holder into an effective super-admin', function (): void {
    bindActiveUsers();
    $mixed = exclusiveUser('super-admin', 'reader');
    $admin = exclusiveUser('admin');

    expect(fn () => app(ExclusiveSuperAdmin::class)->write($mixed, fn () => $mixed->removeRole('reader'), $admin))
        ->toThrow(ExclusiveSuperAdminException::class, 'may not manage super-admins')
        ->and(directRoles($mixed))->toBe(['reader', 'super-admin']);
});

it('lets a super-admin clean up a mixed holder', function (): void {
    bindActiveUsers();
    $mixed = exclusiveUser('super-admin', 'reader');
    $superAdmin = exclusiveUser('super-admin');

    app(ExclusiveSuperAdmin::class)->write($mixed, fn () => $mixed->removeRole('reader'), $superAdmin);

    expect(directRoles($mixed))->toBe(['super-admin'])
        ->and(app(EffectivePermissionResolver::class)->isSuperAdmin($mixed))->toBeTrue();
});

it('drops a verdict read inside a write that throws', function (): void {
    $user = exclusiveUser('reader');

    expect(fn () => writeRoles($user, function () use ($user): never {
        $user->syncRoles(['super-admin']);
        expect(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeTrue();

        throw new RuntimeException('Later step failed.');
    }))->toThrow(RuntimeException::class, 'Later step failed.')
        ->and(directRoles($user))->toBe(['reader'])
        ->and(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeFalse();
});

it('refuses a write for a user row that does not exist', function (): void {
    $ghost = (new SpatieUser)->forceFill(['id' => 999]);
    $ghost->exists = true;

    expect(fn () => writeRoles($ghost, fn (): null => null))->toThrow(LogicException::class, 'every user row to exist');
});

/** Uses the real group schema for writes that go through the package source. */
function usePackageGroupsForExclusiveWrites(): void
{
    /** @var Migration $migration */
    $migration = require dirname(__DIR__, 2).'/database/migrations/groups/2026_11_22_120000_create_user_groups_tables.php';
    $migration->up();

    app()->scoped(GroupRoleSourceContract::class, fn (): GroupRoleSourceContract => app()->build(EloquentGroupRoleSource::class));
    app()->forgetScopedInstances();
    bindActiveUsers();
    expect(app(GroupRoleSourceContract::class))->toBeInstanceOf(EloquentGroupRoleSource::class);
}

it('rolls a shared group write back for every member when one member breaks the rule', function (): void {
    usePackageGroupsForExclusiveWrites();

    $plain = exclusiveUser();
    $reader = exclusiveUser('reader');

    expect(fn () => app(ExclusiveSuperAdmin::class)->write([$plain, $reader], function () use ($reader, $plain): void {
        $groupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'admins', 'is_instance' => true]);
        DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => Role::findByName('super-admin')->id]);
        DB::table('user_group_user')->insert([
            ['user_group_id' => $groupId, 'user_id' => $plain->id],
            ['user_group_id' => $groupId, 'user_id' => $reader->id],
        ]);
    }))->toThrow(ExclusiveSuperAdminException::class, "User [{$reader->id}]")
        ->and(DB::table('user_groups')->count())->toBe(0)
        ->and(DB::table('user_group_user')->count())->toBe(0);
});

it('requires super-admin authority to schedule a super-admin grant', function (?int $expiryOffset): void {
    usePackageGroupsForExclusiveWrites();
    $this->freezeSecond();
    $startsAt = now('UTC')->addDay();
    $expiresAt = $expiryOffset === null ? null : $startsAt->copy()->addSeconds($expiryOffset);
    $admin = exclusiveUser('admin');
    $superAdmin = exclusiveUser('super-admin');
    $member = exclusiveUser();
    $groupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'admins', 'is_instance' => true]);
    DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => Role::findByName('super-admin')->id]);

    $write = fn (): bool => DB::table('user_group_user')->insert([
        'user_group_id' => $groupId,
        'user_id' => $member->id,
        'starts_at' => $startsAt,
        'expires_at' => $expiresAt,
    ]);
    $exclusive = app(ExclusiveSuperAdmin::class);

    expect(fn () => $exclusive->write($member, $write, $admin))
        ->toThrow(ExclusiveSuperAdminException::class, 'may not manage super-admins')
        ->and(DB::table('user_group_user')->count())->toBe(0);

    $exclusive->write($member, $write, $superAdmin);
    $resolver = app(EffectivePermissionResolver::class);

    expect($resolver->isSuperAdmin($member))->toBeFalse();

    $this->travelTo($startsAt);
    $resolver->forget($member);

    expect($resolver->isSuperAdmin($member))->toBeTrue();
})->with(['open-ended' => [null], 'finite' => [60]]);

/** Creates a membership write so the tests can exercise both assignment orders. */
function scheduledExclusiveRole(SpatieUser $user, string $roleName): Closure
{
    $groupId = DB::table('user_groups')->insertGetId([
        'public_id' => (string) Str::uuid(),
        'name' => $roleName,
        'is_instance' => true,
    ]);
    DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => Role::findByName($roleName)->id]);

    return fn (): bool => DB::table('user_group_user')->insert([
        'user_group_id' => $groupId,
        'user_id' => $user->id,
        'starts_at' => now('UTC')->addDay(),
    ]);
}

it('rejects mixing scheduled super-admin and other roles in either write order', function (bool $isSuperAdminFirst, bool $isOtherRoleScheduled): void {
    usePackageGroupsForExclusiveWrites();
    $member = exclusiveUser();
    $assignSuperAdmin = scheduledExclusiveRole($member, 'super-admin');
    $assignOtherRole = $isOtherRoleScheduled
        ? scheduledExclusiveRole($member, 'reader')
        : fn () => $member->assignRole('reader');
    $exclusive = app(ExclusiveSuperAdmin::class);

    $exclusive->write($member, $isSuperAdminFirst ? $assignSuperAdmin : $assignOtherRole);

    expect(fn () => $exclusive->write($member, $isSuperAdminFirst ? $assignOtherRole : $assignSuperAdmin))
        ->toThrow(ExclusiveSuperAdminException::class, 'together with other roles')
        ->and(DB::table('user_group_user')->count())->toBe((int) ($isSuperAdminFirst || $isOtherRoleScheduled))
        ->and(directRoles($member))->toBe($isSuperAdminFirst || $isOtherRoleScheduled ? [] : ['reader']);
})->with([
    'scheduling super-admin for a reader' => [false, false],
    'assigning a reader role to a scheduled super-admin' => [true, false],
    'scheduling super-admin for a future reader' => [false, true],
    'scheduling a reader role for a future super-admin' => [true, true],
]);

it('refuses a future role for an effective super-admin while reads still count only effective roles', function (): void {
    usePackageGroupsForExclusiveWrites();
    $member = exclusiveUser('super-admin');
    $scheduleReader = scheduledExclusiveRole($member, 'reader');

    expect(fn () => app(ExclusiveSuperAdmin::class)->write($member, $scheduleReader))
        ->toThrow(ExclusiveSuperAdminException::class, 'together with other roles')
        ->and(DB::table('user_group_user')->count())->toBe(0);

    // A legacy write can leave this data behind. It only changes access once
    // the reader membership takes effect.
    $scheduleReader();

    expect(app(EffectivePermissionResolver::class)->isSuperAdmin($member))->toBeTrue();
});

it('protects a scheduled super-admin and lets only a super-admin cancel the membership', function (): void {
    usePackageGroupsForExclusiveWrites();
    $member = exclusiveUser();
    $admin = exclusiveUser('admin');
    $superAdmin = exclusiveUser('super-admin');
    $exclusive = app(ExclusiveSuperAdmin::class);
    $exclusive->write($member, scheduledExclusiveRole($member, 'super-admin'), $superAdmin);
    $guard = app(SuperAdminGuard::class);

    expect($guard->isProtectedFrom($admin, $member))->toBeTrue()
        ->and($guard->isProtectedFrom($superAdmin, $member))->toBeFalse()
        ->and(app(EffectivePermissionResolver::class)->isSuperAdmin($member))->toBeFalse();

    $cancel = fn (): int => DB::table('user_group_user')->where('user_id', $member->id)->delete();

    expect(fn () => $exclusive->write($member, $cancel, $admin))
        ->toThrow(ExclusiveSuperAdminException::class, "User [{$member->id}] has a scheduled super-admin grant, and the acting user may not manage super-admins.")
        ->and(DB::table('user_group_user')->count())->toBe(1)
        ->and($exclusive->write($member, $cancel, $superAdmin))->toBe(1)
        ->and($guard->isProtectedFrom($admin, $member))->toBeFalse();
});

it('allows an ordinary admin to write a membership with an empty future window', function (): void {
    usePackageGroupsForExclusiveWrites();
    $startsAt = now('UTC')->addDay();
    $member = exclusiveUser();
    $groupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'admins', 'is_instance' => true]);
    DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => Role::findByName('super-admin')->id]);

    app(ExclusiveSuperAdmin::class)->write($member, fn (): bool => DB::table('user_group_user')->insert([
        'user_group_id' => $groupId,
        'user_id' => $member->id,
        'starts_at' => $startsAt,
        'expires_at' => $startsAt,
    ]), exclusiveUser('admin'));

    expect(DB::table('user_group_user')->count())->toBe(1);
});

it('names the user, or unknown, in both exceptions', function (): void {
    $named = new GenericUser(['id' => 'u-7']);

    expect(ExclusiveSuperAdminException::forUser($named)->getMessage())->toStartWith('User [u-7] would hold')
        ->and(ExclusiveSuperAdminException::promotionBy(new GenericUser(['id' => 12]))->getMessage())->toStartWith('User [12] would become')
        ->and(ExclusiveSuperAdminException::forUser(new GenericUser(['id' => null]))->getMessage())->toStartWith('User [unknown]');
});

it('locks the users in key order', function (): void {
    $first = exclusiveUser();
    $second = exclusiveUser();
    DB::enableQueryLog();

    app(ExclusiveSuperAdmin::class)->write([$second, $first], fn (): null => null);

    // One statement locks every row, so the database takes them in this order.
    $lock = DB::getQueryGrammar()->compileSelect(DB::table('users')->select('users.id')->whereIntegerInRaw('users.id', [$first->id, $second->id])->orderBy('users.id')->lockForUpdate());

    expect(array_column(DB::getQueryLog(), 'query'))->toContain($lock);
});

it('checks a large group in set queries, and still finds its one super-admin', function (): void {
    usePackageGroupsForExclusiveWrites();
    $users = array_map(static fn (): SpatieUser => exclusiveUser(), range(1, 250));
    $count = static function (array $users): int {
        DB::flushQueryLog();
        DB::enableQueryLog();
        app(ExclusiveSuperAdmin::class)->write($users, fn (): null => null);
        DB::disableQueryLog();

        return count(DB::getQueryLog());
    };

    // Two IN lists of at most 200 users instead of one.
    expect($count($users))->toBeLessThan($count([$users[0]]) * 2);

    // The holder is in the second list, listed twice, and gains a second role in the write.
    $holder = $users[249];
    $holder->roles()->attach(Role::findByName('super-admin'));

    expect(fn () => app(ExclusiveSuperAdmin::class)->write([...$users, $holder], fn () => $holder->roles()->attach(Role::findByName('reader'))))
        ->toThrow(ExclusiveSuperAdminException::class, "User [{$holder->id}]");
});

it('locks the assignments it searches for a recount, and not for a role write', function (): void {
    usePackageGroupsForExclusiveWrites();
    exclusiveUser('super-admin');
    $connection = DB::connection();

    // SQLite compiles no lock clause, so its grammar marks the request instead.
    if ($connection->getDriverName() === 'sqlite') {
        $connection->setQueryGrammar(new class($connection) extends SQLiteGrammar
        {
            protected function compileLock(Builder $query, $value): string
            {
                return $value === true ? '/* for update */' : '';
            }
        });
    }

    $locked = static function (bool ...$shouldLock) use ($connection): array {
        $connection->flushQueryLog();
        $connection->enableQueryLog();
        app(EffectivePermissionResolver::class)->superAdminCandidates(SpatieUser::query(), ...$shouldLock);
        $connection->disableQueryLog();

        return array_map(static fn (array $query): bool => str_contains($query['query'], 'for update'), $connection->getQueryLog());
    };

    try {
        // The role, its direct holders, and the members of its instance groups.
        expect($locked())->toBe([true, true, true])
            ->and($locked(false))->toBe([false, false, false]);
    } finally {
        $connection->useDefaultQueryGrammar();
    }
});

it('checks a user whose model reports roles in its own way', function (): void {
    usePackageGroupsForExclusiveWrites();
    $user = (new class extends SpatieUser
    {
        protected $table = 'users';

        public function getRoleNames(): Collection
        {
            return collect(['super-admin']);
        }
    })->forceFill(['id' => exclusiveUser()->id]);

    expect(app(EffectivePermissionResolver::class)->possibleSuperAdmins([$user]))->toBe([$user])
        ->and(app(EffectivePermissionResolver::class)->possibleSuperAdmins([exclusiveUser()]))->toBe([]);
});

it('refuses to write for a user that was never saved', function (): void {
    expect(fn () => app(ExclusiveSuperAdmin::class)->write(new SpatieUser, fn (): null => null))
        ->toThrow(LogicException::class, 'needs persisted users');
});

it('reads the effective super-admin state fresh before the write', function (): void {
    // A raw attach after a cached verdict: the user already is a super-admin.
    bindActiveUsers();
    $user = exclusiveUser();
    expect(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeFalse();
    $user->roles()->attach(Role::findByName('super-admin'));

    app(ExclusiveSuperAdmin::class)->write($user, fn (): null => null, exclusiveUser('admin'));

    expect(directRoles($user))->toBe(['super-admin']);
});

it('leaves no stale roles loaded on the user after a refused write', function (): void {
    $user = exclusiveUser('reader');

    try {
        writeRoles($user, function () use ($user): void {
            $user->syncRoles(['super-admin', 'reader']);
            $user->load('roles');
        });
    } catch (ExclusiveSuperAdminException) {
    }

    expect($user->relationLoaded('roles'))->toBeFalse();
});

it('refuses users on different connections in one write', function (): void {
    config()->set('database.connections.other', ['driver' => 'sqlite', 'database' => ':memory:']);
    $elsewhere = exclusiveUser();
    $elsewhere->setConnection('other');

    expect(fn () => app(ExclusiveSuperAdmin::class)->write([exclusiveUser(), $elsewhere], fn (): null => null))
        ->toThrow(LogicException::class, 'all on one connection');
});

it('lists nothing for a users model without roles, and says when a group source cannot be listed', function (): void {
    expect(app(ExclusiveSuperAdmin::class)->listsEveryHolder())->toBeFalse();

    foreach ([Principal::class, stdClass::class, null] as $userModel) {
        config()->set('auth.providers.users.model', $userModel);
        expect(app(ExclusiveSuperAdmin::class)->mixedHolderIds())->toBe([]);
    }
});

it('refuses a mixed holder who makes themselves an effective super-admin', function (): void {
    // Codex final check of #74: the actor's authority is read before the write.
    bindActiveUsers();
    $mixed = exclusiveUser('super-admin', 'reader');

    expect(fn () => app(ExclusiveSuperAdmin::class)->write($mixed, fn () => $mixed->removeRole('reader'), $mixed))
        ->toThrow(ExclusiveSuperAdminException::class, 'may not manage super-admins')
        ->and(directRoles($mixed))->toBe(['reader', 'super-admin']);
});

it('reads the actor\'s authority fresh, not from a verdict cached before a demotion', function (): void {
    bindActiveUsers();
    $actor = exclusiveUser('super-admin');
    expect(app(EffectivePermissionResolver::class)->isSuperAdmin($actor))->toBeTrue();
    $actor->roles()->detach();
    $target = exclusiveUser('reader');

    expect(fn () => app(ExclusiveSuperAdmin::class)->write($target, fn () => $target->syncRoles(['super-admin']), $actor))
        ->toThrow(ExclusiveSuperAdminException::class, 'may not manage super-admins')
        ->and(directRoles($target))->toBe(['reader']);
});

it('reports a withheld bypass once per scope, even after the verdict is forgotten', function (): void {
    Event::fake([SuperAdminBypassWithheldEvent::class]);
    $user = exclusiveUser('super-admin', 'reader');
    $resolver = app(EffectivePermissionResolver::class);

    $resolver->isSuperAdmin($user);
    $resolver->forget($user);
    $resolver->isSuperAdmin($user);
    $resolver->flush();
    $resolver->isSuperAdmin($user);

    Event::assertDispatchedTimes(SuperAdminBypassWithheldEvent::class, 1);

    // Another subject is reported on its own.
    $resolver->isSuperAdmin(exclusiveUser('super-admin', 'admin'));
    Event::assertDispatchedTimes(SuperAdminBypassWithheldEvent::class, 2);
});

it('logs a withheld bypass once, without the user id', function (): void {
    Log::spy();
    $user = exclusiveUser('super-admin', 'reader');
    $resolver = app(EffectivePermissionResolver::class);

    $resolver->isSuperAdmin($user);
    $resolver->flush();
    $resolver->isSuperAdmin($user);

    Log::shouldHaveReceived('warning')->once()->withArgs(fn (string $message): bool => str_contains($message, 'bypass is withheld') && ! str_contains($message, (string) $user->id));
});

it('serialises two overlapping writes so the second sees the first (InnoDB, PostgreSQL)', function (): void {
    // Codex final check of #74: locks before any plain read, on the default isolation.
    if (! function_exists('pcntl_fork') || ! in_array(DB::getDriverName(), ['mysql', 'mariadb', 'pgsql'], true)) {
        $this->markTestSkipped('Needs pcntl and a server database with row locks.');
    }

    $user = exclusiveUser();
    $gate = sys_get_temp_dir().'/qiick-access-exclusive-'.getmypid();
    @unlink($gate);

    $childPid = pcntl_fork();

    if ($childPid === 0) {
        try {
            DB::purge();
            DB::reconnect();
            app(ExclusiveSuperAdmin::class)->write($user, function () use ($user, $gate): void {
                file_put_contents($gate, 'locked');
                usleep(400_000);
                $user->assignRole('super-admin');
            });
            exit(0);
        } catch (Throwable $throwable) {
            fwrite(STDERR, $throwable->getMessage().PHP_EOL);
            exit(30);
        }
    }

    $deadline = microtime(true) + 5;

    while (! is_file($gate) && microtime(true) < $deadline) {
        usleep(5_000);
    }

    DB::purge();
    DB::reconnect();
    $refused = false;

    try {
        app(ExclusiveSuperAdmin::class)->write($user, fn () => $user->assignRole('reader'));
    } catch (ExclusiveSuperAdminException) {
        $refused = true;
    }

    pcntl_waitpid($childPid, $status);
    @unlink($gate);

    expect(pcntl_wexitstatus($status))->toBe(0)
        ->and($refused)->toBeTrue()
        ->and(directRoles($user))->toBe(['super-admin']);
})->group('engines');

it('refuses a promotion written without Spatie events, such as a raw pivot change', function (): void {
    bindActiveUsers();
    $mixed = exclusiveUser('super-admin', 'reader');
    $admin = exclusiveUser('admin');

    expect(fn () => app(ExclusiveSuperAdmin::class)->write($mixed, fn () => $mixed->roles()->detach(Role::findByName('reader')), $admin))
        ->toThrow(ExclusiveSuperAdminException::class, 'may not manage super-admins')
        ->and(directRoles($mixed))->toBe(['reader', 'super-admin']);
});

it('gives a write without an actor no super-admin authority while someone acts', function (Closure $act): void {
    usePackageGroupsForExclusiveWrites();
    $user = exclusiveUser('reader');
    $act();

    expect(fn () => writeRoles($user, fn () => $user->syncRoles(['super-admin'])))
        ->toThrow(ExclusiveSuperAdminException::class, 'may not manage super-admins')
        ->and(directRoles($user))->toBe(['reader']);

    // Other role writes stay possible.
    writeRoles($user, fn () => $user->syncRoles(['admin']));
    expect(directRoles($user))->toBe(['admin']);
})->with([
    'an API key without a user' => [fn () => AccessContext::enter(new ActorContextData(ActorKindEnum::ApiKey, null, (string) Str::uuid()))],
    'an API key owned by a super-admin' => [fn () => AccessContext::enter(new ActorContextData(ActorKindEnum::ApiKey, exclusiveUser('super-admin')))],
    'a web session' => [fn () => AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, exclusiveUser('admin')))],
    'a web session without a user' => [fn () => AccessContext::enter(new ActorContextData(ActorKindEnum::WebSession, null))],
    'an unattended job on behalf of a user' => [fn () => AccessContext::enter(new ActorContextData(ActorKindEnum::Unattended, exclusiveUser('admin')))],
    'a signed-in user no context was entered for' => [fn () => auth()->guard()->setUser(exclusiveUser('admin'))],
    'an API actor only the resolver reports' => [function (): void {
        actorResolverReports(new ActorContextData(ActorKindEnum::OAuthGrant, null));
    }],
    'an API actor the product resolver hides' => [function (): void {
        AccessContext::enter(new ActorContextData(ActorKindEnum::ApiKey, null));
        actorResolverReports(new ActorContextData(ActorKindEnum::Unattended, null));
    }],
    'a queued job an API actor dispatched' => [function (): void {
        AccessContext::enter(new ActorContextData(ActorKindEnum::ApiKey, exclusiveUser('super-admin'), (string) Str::uuid()));
        $stamper = app(ActorPayloadStamper::class);
        $payload = $stamper->stamp();
        AccessContext::clear();
        $stamper->beginJob($payload, 'database');
    }],
]);

it('trusts a write without an actor when an unattended context names nobody', function (): void {
    $user = exclusiveUser('reader');
    AccessContext::enter(new ActorContextData(ActorKindEnum::Unattended, null));

    writeRoles($user, fn () => $user->syncRoles(['super-admin']));

    expect(directRoles($user))->toBe(['super-admin']);
});

function actorResolverReports(ActorContextData $context): void
{
    $actors = Mockery::mock(ActorResolverContract::class);
    $actors->shouldReceive('current')->andReturn($context);
    app()->instance(ActorResolverContract::class, $actors);
}
