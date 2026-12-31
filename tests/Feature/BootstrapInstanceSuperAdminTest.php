<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Database\MultipleRecordsFoundException;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Events\InstanceSuperAdminBootstrappedEvent;
use Qiick\Access\ExclusiveSuperAdminException;
use Qiick\Access\Groups\BootstrapInstanceSuperAdminAction;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Resources\ResourceEpochService;
use Qiick\Access\Resources\ResourceRoleWriteContextService;
use Qiick\Access\Tests\Support\OtherTableUser;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureGovernance;
use Qiick\Access\Tests\Support\SpatieUser;
use Qiick\Access\Tests\Support\StiAdminUser;
use Qiick\Access\Tests\Support\UuidTeamPermissionMigration;
use Spatie\Permission\PermissionRegistrar;

pest()->group('engines');

/** Build the real group and Spatie schema for fresh installs on each engine. */
function migrateBootstrapFixture(bool $hasTeams = true): void
{
    config()->set('auth.providers.users.model', SpatieUser::class);
    config()->set('permission.teams', $hasTeams);
    config()->set('permission.column_names.team_foreign_key', 'organisation_id');
    config()->set('access.resource_grants.enabled', true);
    app()->scoped(ResourceRoleWriteContextService::class);

    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->uuid('public_id')->nullable()->unique();
        $table->boolean('is_active')->default(true);
    });

    UuidTeamPermissionMigration::make()->up();
    $migrations = dirname(__DIR__, 2).'/database/migrations';
    (require $migrations.'/groups/2026_11_22_120000_create_user_groups_tables.php')->up();
    (require $migrations.'/principals/2026_11_24_100000_create_principals_table.php')->up();
    (require $migrations.'/resources/2026_12_02_000000_create_resource_grants_tables.php')->up();
    Schema::create('perimeter_audit_fixtures', static function (Blueprint $table): void {
        $table->id();
        $table->string('operation');
    });
    app()->instance(ResourceGrantGovernanceContract::class, new PerimeterFixtureGovernance);

    $registrar = app(PermissionRegistrar::class);
    $registrar->teams = $hasTeams;
    $registrar->teamsKey = 'organisation_id';
    $registrar->forgetCachedPermissions();

    app()->instance(ActiveUsersContract::class, new class implements ActiveUsersContract
    {
        public function query(): Builder
        {
            return SpatieUser::query()->where('is_active', true);
        }
    });
}

function createBootstrapUser(bool $isActive = true, bool $hasPublicId = true): SpatieUser
{
    return SpatieUser::query()->create(['public_id' => $hasPublicId ? (string) Str::uuid7() : null, 'is_active' => $isActive]);
}

function createBootstrapRole(string $name = 'super-admin', ?string $organisationId = null): int
{
    return (int) DB::table('roles')->insertGetId([
        'name' => $name,
        'guard_name' => 'web',
        'public_id' => (string) Str::uuid7(),
        ...(config('permission.teams') === true ? ['organisation_id' => $organisationId] : []),
    ]);
}

afterEach(function (): void {
    foreach (['perimeter_audit_fixtures', 'resource_grant_terms', 'resource_grant_source_slots', 'resource_grant_epochs', 'resource_grant_registry', 'resource_grants', 'principals', 'user_group_user', 'user_group_role', 'user_groups', 'model_has_roles', 'model_has_permissions', 'role_has_permissions', 'roles', 'permissions', 'users'] as $table) {
        Schema::dropIfExists($table);
    }

    DB::table('access_locks')->where('name', 'instance_super_admin_bootstrapped')->delete();
});

it('bootstraps an instance group and publishes one audit event after the setup commits', function (bool $hasTeams): void {
    migrateBootstrapFixture($hasTeams);
    $user = createBootstrapUser(hasPublicId: $hasTeams);
    $role = createBootstrapRole();

    if ($hasTeams) {
        createBootstrapRole(organisationId: (string) Str::uuid7());
    }

    $events = [];
    Event::listen(InstanceSuperAdminBootstrappedEvent::class, static function (InstanceSuperAdminBootstrappedEvent $event) use (&$events): void {
        $events[] = $event;
    });
    $action = app(BootstrapInstanceSuperAdminAction::class);

    DB::transaction(function () use ($action, $user, &$events): void {
        $action->execute($user);

        expect($events)->toBe([]);
    });

    $group = UserGroup::query()->sole();

    expect($group->getAttribute('name'))->toBe('Instance Super Admins')
        ->and($group->is_instance)->toBeTrue()
        ->and($group->organisation_id)->toBeNull()
        ->and($group->roles()->sole()->getKey())->toBe($role)
        ->and($group->members()->sole()->is($user))->toBeTrue()
        ->and(DB::table('model_has_roles')->count())->toBe(0)
        ->and(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeTrue()
        ->and($events)->toHaveCount(1)
        ->and($events[0]->groupPublicId)->toBe($group->getAttribute('public_id'))
        ->and($events[0]->userPublicId)->toBe($user->getAttribute('public_id'));
})->with([true, false]);

it('reuses the single eligible instance group without changing its identity', function (string $name, bool $hasReservedRole): void {
    migrateBootstrapFixture();
    $role = createBootstrapRole();
    $user = createBootstrapUser();
    $group = new UserGroup(['name' => $name]);
    $group->forceFill(['is_instance' => true])->save();

    if ($hasReservedRole) {
        DB::table('user_group_role')->insert(['user_group_id' => $group->getKey(), 'role_id' => $role]);
    }

    Event::fake([InstanceSuperAdminBootstrappedEvent::class]);
    app(BootstrapInstanceSuperAdminAction::class)->execute($user);

    $storedGroup = UserGroup::query()->sole();

    expect($storedGroup->is($group))->toBeTrue()
        ->and($storedGroup->getAttribute('name'))->toBe($name)
        ->and($storedGroup->roles()->sole()->getKey())->toBe($role)
        ->and($storedGroup->members()->sole()->is($user))->toBeTrue();
    Event::assertDispatched(InstanceSuperAdminBootstrappedEvent::class, static fn (InstanceSuperAdminBootstrappedEvent $event): bool => $event->groupPublicId === $group->getAttribute('public_id'));
})->with([
    'reserved name with reserved role' => ['Instance Super Admins', true],
    'custom name without roles' => ['Installation Administrators', false],
]);

it('refuses to turn an incompatible live instance group into the bootstrap group', function (string $groupState): void {
    migrateBootstrapFixture();
    $role = createBootstrapRole();
    $candidate = createBootstrapUser();
    $group = new UserGroup(['name' => 'Existing instance group']);
    $group->forceFill(['is_instance' => true, 'source' => $groupState === 'managed' ? 'directory' : null])->save();
    DB::table('user_group_role')->insert(['user_group_id' => $group->getKey(), 'role_id' => $role]);

    if ($groupState === 'expired member') {
        $holder = createBootstrapUser();
        DB::table('user_group_user')->insert([
            'user_group_id' => $group->getKey(),
            'user_id' => $holder->getKey(),
            'expires_at' => '2000-01-01 00:00:00',
        ]);
    }

    if ($groupState === 'other role') {
        DB::table('user_group_role')->insert(['user_group_id' => $group->getKey(), 'role_id' => createBootstrapRole('editor')]);
    }

    if ($groupState === 'resource grant') {
        DB::table('resource_grants')->insert([
            'public_id' => (string) Str::uuid7(), 'subject_kind' => 'group', 'user_group_id' => $group->getKey(),
            'resource_type' => 'fixture.item', 'scope_kind' => 'boundary', 'action_kind' => 'single', 'action_key' => 'read',
            'action_version' => 1, 'effect' => 'allow', 'constraints' => '[]', 'term_count' => 0, 'predicate_digest' => 'fixture',
            'source' => 'manual', 'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    expect(fn () => app(BootstrapInstanceSuperAdminAction::class)->execute($candidate))
        ->toThrow(LogicException::class, 'Bootstrap requires a local, memberless instance group without grants and with only the reserved role, if any.')
        ->and(UserGroup::query()->sole()->is($group))->toBeTrue()
        ->and($group->members()->whereKey($candidate->getKey())->exists())->toBeFalse();
})->with(['managed', 'expired member', 'other role', 'resource grant']);

it('records the bootstrap with governance and refreshes the member perimeter epoch', function (): void {
    migrateBootstrapFixture();
    createBootstrapRole();
    $user = createBootstrapUser();
    Event::fake([InstanceSuperAdminBootstrappedEvent::class]);

    app(BootstrapInstanceSuperAdminAction::class)->execute($user);

    $group = UserGroup::query()->sole();
    $snapshots = app(ResourceGrantGovernanceContract::class)->snapshots;
    expect($snapshots)->toHaveCount(1)
        ->and($snapshots[0]['operation'])->toBe('instance-super-admin-bootstrap')
        ->and($snapshots[0]['before'])->toBeNull()
        ->and($snapshots[0]['after'])->toMatchArray([
            'public_id' => $group->getAttribute('public_id'),
            'organisation_id' => null,
            'is_deleted' => false,
            'role_public_ids' => [$group->roles()->sole()->getAttribute('public_id')],
            'member_public_id' => $user->getAttribute('public_id'),
            'is_provisioning' => false,
        ])
        ->and(DB::table('resource_grant_epochs')->where([
            'boundary_key' => 'instance',
            'subject_key' => ResourceEpochService::subject('instance-member', $user->getKey()),
        ])->value('version'))->toEqual(1);
});

it('neither records governance nor advances epochs without resource grants', function (): void {
    migrateBootstrapFixture();
    config()->set('access.resource_grants.enabled', false);
    createBootstrapRole();
    Event::fake([InstanceSuperAdminBootstrappedEvent::class]);

    app(BootstrapInstanceSuperAdminAction::class)->execute(createBootstrapUser());

    expect(app(ResourceGrantGovernanceContract::class)->snapshots)->toBe([])
        ->and(DB::table('resource_grant_epochs')->count())->toBe(0)
        ->and(UserGroup::query()->sole()->members()->count())->toBe(1);
});

it('refuses bootstrap when multiple live instance groups exist', function (): void {
    migrateBootstrapFixture();
    createBootstrapRole();

    foreach (['First instance group', 'Second instance group'] as $name) {
        (new UserGroup(['name' => $name]))->forceFill(['is_instance' => true])->save();
    }

    expect(fn () => app(BootstrapInstanceSuperAdminAction::class)->execute(createBootstrapUser()))
        ->toThrow(LogicException::class, 'Bootstrap requires a single live instance group at most.')
        ->and(UserGroup::query()->count())->toBe(2)
        ->and(DB::table('user_group_user')->count())->toBe(0);
});

it('ignores a soft-deleted instance group and its past assignment on an installation without a bootstrap record', function (): void {
    migrateBootstrapFixture();
    $role = createBootstrapRole();
    $holder = createBootstrapUser();
    $candidate = createBootstrapUser();
    $oldGroup = new UserGroup(['name' => 'Instance Super Admins']);
    $oldGroup->forceFill(['is_instance' => true, 'deleted_at' => now()])->save();
    DB::table('user_group_role')->insert(['user_group_id' => $oldGroup->getKey(), 'role_id' => $role]);
    DB::table('user_group_user')->insert(['user_group_id' => $oldGroup->getKey(), 'user_id' => $holder->getKey()]);

    app(BootstrapInstanceSuperAdminAction::class)->execute($candidate);

    expect(UserGroup::query()->sole()->members()->sole()->is($candidate))->toBeTrue()
        ->and(UserGroup::onlyTrashed()->sole()->members()->sole()->is($holder))->toBeTrue();
});

it('surfaces the documented exceptions for missing or duplicate roles and a reserved name collision', function (string $configuration, string $exceptionClass): void {
    migrateBootstrapFixture();

    if ($configuration !== 'missing role') {
        createBootstrapRole();
    }

    if ($configuration === 'duplicate role') {
        createBootstrapRole();
    }

    if ($configuration === 'name collision') {
        UserGroup::query()->create(['name' => 'Instance Super Admins']);
    }

    expect(fn () => app(BootstrapInstanceSuperAdminAction::class)->execute(createBootstrapUser()))
        ->toThrow($exceptionClass)
        ->and(DB::table('user_group_user')->count())->toBe(0);
})->with([
    'missing role' => ['missing role', ModelNotFoundException::class],
    'duplicate role' => ['duplicate role', MultipleRecordsFoundException::class],
    'name collision' => ['name collision', UniqueConstraintViolationException::class],
]);

it('refuses bootstrap while an instance super-admin assignment exists', function (string $assignment): void {
    migrateBootstrapFixture();
    $holder = createBootstrapUser(isActive: $assignment !== 'inactive');
    $candidate = createBootstrapUser();
    $role = createBootstrapRole();
    $organisationId = (string) Str::uuid7();

    if (in_array($assignment, ['direct', 'inactive', 'mixed'], true)) {
        DB::table('model_has_roles')->insert([
            'model_type' => $holder->getMorphClass(),
            'model_id' => $holder->getKey(),
            'role_id' => $role,
            'organisation_id' => $organisationId,
        ]);

        if ($assignment === 'mixed') {
            DB::table('model_has_roles')->insert([
                'model_type' => $holder->getMorphClass(),
                'model_id' => $holder->getKey(),
                'role_id' => createBootstrapRole('editor'),
                'organisation_id' => $organisationId,
            ]);
        }
    } else {
        $group = new UserGroup(['name' => 'Existing instance group']);
        $group->forceFill(['is_instance' => true])->save();
        DB::table('user_group_role')->insert(['user_group_id' => $group->getKey(), 'role_id' => $role]);
        DB::table('user_group_user')->insert([
            'user_group_id' => $group->getKey(),
            'user_id' => $holder->getKey(),
            'starts_at' => $assignment === 'scheduled' ? '2099-01-01 00:00:00' : null,
        ]);
    }

    Event::fake([InstanceSuperAdminBootstrappedEvent::class]);

    expect(fn () => app(BootstrapInstanceSuperAdminAction::class)->execute($candidate))
        ->toThrow(LogicException::class, 'An instance super-admin assignment already exists.');

    Event::assertNotDispatched(InstanceSuperAdminBootstrappedEvent::class);
})->with(['direct', 'inactive', 'mixed', 'group', 'scheduled']);

it('does not re-open bootstrap if the first assignment later disappears', function (): void {
    migrateBootstrapFixture();
    createBootstrapRole();
    $action = app(BootstrapInstanceSuperAdminAction::class);
    $action->execute(createBootstrapUser());
    DB::table('user_group_user')->delete();

    expect(fn () => $action->execute(createBootstrapUser()))
        ->toThrow(LogicException::class, 'The first instance super-admin has already been bootstrapped.');
});

it('rolls back the assignment, bootstrap claim and audit event with outer setup', function (): void {
    migrateBootstrapFixture();
    createBootstrapRole();
    $user = createBootstrapUser();
    Event::fake([InstanceSuperAdminBootstrappedEvent::class]);
    $action = app(BootstrapInstanceSuperAdminAction::class);

    DB::beginTransaction();
    $action->execute($user);
    DB::rollBack();

    expect(UserGroup::query()->count())->toBe(0)
        ->and(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeFalse();
    Event::assertNotDispatched(InstanceSuperAdminBootstrappedEvent::class);

    $action->execute($user);

    Event::assertDispatchedTimes(InstanceSuperAdminBootstrappedEvent::class);
});

it('rejects inactive users and users outside the installation directory', function (): void {
    migrateBootstrapFixture();
    createBootstrapRole();
    $action = app(BootstrapInstanceSuperAdminAction::class);

    expect(fn () => $action->execute(createBootstrapUser(isActive: false)))
        ->toThrow(LogicException::class, 'Bootstrap requires an active user.')
        ->and(fn () => $action->execute(new OtherTableUser))
        ->toThrow(LogicException::class, 'Bootstrap requires a user from the installation account directory.')
        ->and(UserGroup::query()->count())->toBe(0);
});

it('rejects grant targets and active directories with mismatched storage', function (string $boundary): void {
    migrateBootstrapFixture();
    createBootstrapRole();
    $user = createBootstrapUser();
    $account = new SpatieUser;
    config()->set('database.connections.other_bootstrap', config('database.connections.'.DB::getDefaultConnection()));

    match ($boundary) {
        'target connection' => $user->setConnection('other_bootstrap'),
        'target table' => $user->setTable('other_users'),
        'directory connection' => $account->setConnection('other_bootstrap'),
        'directory table' => $account->setTable('other_users'),
        'directory key' => $account->setKeyName('public_id'),
    };

    app()->instance(ActiveUsersContract::class, Mockery::mock(ActiveUsersContract::class, ['query' => $account->newQuery()]));

    expect(fn () => app(BootstrapInstanceSuperAdminAction::class)->execute($user))
        ->toThrow(LogicException::class, 'Bootstrap requires a user from the installation account directory.');
})->with(['target connection', 'target table', 'directory connection', 'directory table', 'directory key']);

it('accepts a configured member model and omits malformed user IDs from the audit event', function (): void {
    migrateBootstrapFixture(false);
    createBootstrapRole();
    config()->set('access.group_member_model', StiAdminUser::class);
    $user = StiAdminUser::query()->create(['public_id' => 'not-a-uuid']);
    Event::fake([InstanceSuperAdminBootstrappedEvent::class]);

    app(BootstrapInstanceSuperAdminAction::class)->execute($user);

    expect(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeTrue();
    Event::assertDispatched(InstanceSuperAdminBootstrappedEvent::class, static fn (InstanceSuperAdminBootstrappedEvent $event): bool => $event->userPublicId === null);
})->skip(fn (): bool => in_array(DB::connection()->getDriverName(), ['pgsql', 'mariadb'], true), 'These engines store the audit identifier as a native UUID.');

it('rolls back if the configured role source does not see the instance group', function (): void {
    migrateBootstrapFixture();
    createBootstrapRole();
    $user = createBootstrapUser();
    $groupRoles = Mockery::mock(GroupRoleSourceContract::class, ['instanceRoleIdsFor' => [], 'roleIdsFor' => []]);
    app()->instance(GroupRoleSourceContract::class, $groupRoles);

    expect(fn () => app(BootstrapInstanceSuperAdminAction::class)->execute($user))
        ->toThrow(LogicException::class, 'The configured role source does not recognize the bootstrap assignment.')
        ->and(UserGroup::query()->count())->toBe(0);
});

it('preserves ordinary roles when bootstrap would violate exclusivity', function (): void {
    migrateBootstrapFixture();
    createBootstrapRole();
    $user = createBootstrapUser();
    $editorRole = createBootstrapRole('editor');
    DB::table('model_has_roles')->insert([
        'model_type' => $user->getMorphClass(),
        'model_id' => $user->getKey(),
        'role_id' => $editorRole,
        'organisation_id' => (string) Str::uuid7(),
    ]);

    expect(fn () => app(BootstrapInstanceSuperAdminAction::class)->execute($user))
        ->toThrow(ExclusiveSuperAdminException::class)
        ->and(UserGroup::query()->count())->toBe(0)
        ->and(DB::table('model_has_roles')->sole()->role_id)->toBe($editorRole);
});

it('refuses signed-in callers and API actors before any bootstrap commits', function (): void {
    migrateBootstrapFixture();
    createBootstrapRole();
    $user = createBootstrapUser();
    $action = app(BootstrapInstanceSuperAdminAction::class);

    AccessContext::enter(new ActorContextData(ActorKindEnum::ApiKey, $user));

    try {
        expect(fn () => $action->execute($user))->toThrow(ExclusiveSuperAdminException::class);
    } finally {
        AccessContext::clear();
    }

    auth()->guard()->setUser($user);
    expect(fn () => $action->execute($user))->toThrow(ExclusiveSuperAdminException::class)
        ->and(UserGroup::query()->count())->toBe(0);
});

it('allows exactly one of two concurrent instance super-admin bootstraps', function (): void {
    if (! function_exists('pcntl_fork')) {
        $this->markTestSkipped('The bootstrap race needs pcntl.');
    }

    $databaseFile = null;
    $connectionName = DB::getDefaultConnection();
    $connectionConfiguration = config("database.connections.{$connectionName}");

    if (DB::connection()->getDriverName() === 'sqlite') {
        $databaseFile = tempnam(sys_get_temp_dir(), 'access-bootstrap-race-');
        config()->set("database.connections.{$connectionName}.database", $databaseFile);
        config()->set("database.connections.{$connectionName}.transaction_mode", 'DEFERRED');
        config()->set("database.connections.{$connectionName}.busy_timeout", 1000);
        DB::purge($connectionName);
        (require dirname(__DIR__, 2).'/database/migrations/locks/2026_12_01_000000_create_access_locks_table.php')->up();
    }

    migrateBootstrapFixture();
    createBootstrapRole();
    $winner = createBootstrapUser();
    $contender = createBootstrapUser();
    $sockets = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
    expect($sockets)->not->toBeFalse();
    [$parent, $child] = $sockets;
    stream_set_timeout($parent, 10);
    stream_set_timeout($child, 10);
    DB::purge($connectionName);

    $childPid = pcntl_fork();
    expect($childPid)->toBeGreaterThanOrEqual(0);

    if ($childPid === 0) {
        fclose($parent);

        if (fread($child, 1) !== 's') {
            exit(2);
        }

        $driver = DB::connection()->getDriverName();

        match ($driver) {
            'pgsql' => DB::statement('SET lock_timeout = 1000'),
            'mysql', 'mariadb' => DB::statement('SET SESSION innodb_lock_wait_timeout = 1'),
            'sqlite' => null,
        };

        // The losing process must hit a database lock error on the authority
        // row while the winner still owns it, then retry after the commit.
        try {
            app(BootstrapInstanceSuperAdminAction::class)->execute($contender);
            exit(3);
        } catch (QueryException $exception) {
            $isLockError = match ($driver) {
                'pgsql' => ($exception->errorInfo[0] ?? null) === '55P03',
                'mysql', 'mariadb' => ($exception->errorInfo[1] ?? null) === 1205,
                'sqlite' => ($exception->errorInfo[1] ?? null) === 5,
            };

            if (! $isLockError || ! str_contains($exception->getSql(), 'access_locks') || ! in_array('super_admin', $exception->getBindings(), true)) {
                fwrite(STDERR, $exception->getMessage().PHP_EOL);
                exit(4);
            }
        }

        fwrite($child, 'b');

        if (fread($child, 1) !== 'r') {
            exit(5);
        }

        try {
            app(BootstrapInstanceSuperAdminAction::class)->execute($contender);
            exit(6);
        } catch (LogicException $exception) {
            exit($exception->getMessage() === 'The first instance super-admin has already been bootstrapped.' ? 0 : 7);
        }
    }

    fclose($child);

    try {
        try {
            DB::transaction(function () use ($parent, $winner): void {
                app(BootstrapInstanceSuperAdminAction::class)->execute($winner);
                fwrite($parent, 's');

                expect(fread($parent, 1))->toBe('b');
            });
            fwrite($parent, 'r');
        } finally {
            fclose($parent);
            pcntl_waitpid($childPid, $exitStatus);
        }

        expect(pcntl_wifexited($exitStatus))->toBeTrue()
            ->and(pcntl_wexitstatus($exitStatus))->toBe(0)
            ->and(UserGroup::query()->sole()->members()->sole()->is($winner))->toBeTrue()
            ->and(app(EffectivePermissionResolver::class)->isSuperAdmin($contender))->toBeFalse();
    } finally {
        if (is_string($databaseFile)) {
            DB::purge($connectionName);
            unlink($databaseFile);
            config()->set("database.connections.{$connectionName}", $connectionConfiguration);

            if (! Schema::hasTable('access_locks')) {
                (require dirname(__DIR__, 2).'/database/migrations/locks/2026_12_01_000000_create_access_locks_table.php')->up();
            }
        }
    }
});
