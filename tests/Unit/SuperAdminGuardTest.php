<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Relations\Relation;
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

it('runs inside a transaction in a savepoint, rolling back only its own work', function (): void {
    Schema::create('super_admin_guard_probe', function (Blueprint $table): void {
        $table->string('name')->primary();
    });
    $admin = new PermissionedFakeUser(1, ['super-admin']);
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([$admin]));
    $levels = [];

    DB::transaction(function () use ($guard, $admin, &$levels): void {
        DB::table('super_admin_guard_probe')->insert(['name' => 'outer']);

        $wouldLeave = $guard->wouldLeaveNoActiveSuperAdmin(static function () use ($admin, &$levels): void {
            $levels[] = DB::transactionLevel();
            DB::table('super_admin_guard_probe')->insert(['name' => 'demoted']);
            $admin->setRoleNames([]);
        });

        expect($wouldLeave)->toBeTrue()
            ->and(DB::transactionLevel())->toBe(1);
    });

    expect($levels)->toBe([2])
        ->and(DB::table('super_admin_guard_probe')->pluck('name')->all())->toBe(['outer']);

    Schema::drop('super_admin_guard_probe');
});

/**
 * A connection whose primary reports this isolation level; its transaction
 * runs the callback so a supported level reaches the recount.
 */
function connectionAtIsolation(string $driver, ?string $isolation, int $transactionLevel = 0): Connection
{
    $connection = Mockery::mock(Connection::class);
    $connection->shouldReceive('transactionLevel')->andReturn($transactionLevel);
    $connection->shouldReceive('getDriverName')->andReturn($driver);
    // On the primary: the third argument turns the read PDO off.
    $connection->shouldReceive('selectOne')->with(Mockery::type('string'), [], false)->andReturn($isolation === null ? null : (object) ['isolation' => $isolation]);
    $connection->shouldReceive('transaction')->andReturnUsing(static fn (callable $callback): mixed => $callback());

    return $connection;
}

function guardOnConnection(ConnectionInterface $connection): SuperAdminGuard
{
    $builder = Mockery::mock(Builder::class);
    $builder->shouldReceive('getConnection')->andReturn($connection);
    $builder->shouldReceive('lockForUpdate')->andReturnSelf();
    $builder->shouldReceive('get')->andReturn(collect());
    $activeUsers = Mockery::mock(ActiveUsersContract::class);
    $activeUsers->shouldReceive('query')->andReturn($builder);

    return new SuperAdminGuard(resolverForGuardUsers(), $activeUsers);
}

it('runs at an isolation level whose reads follow its locks', function (string $driver, string $isolation): void {
    expect(guardOnConnection(connectionAtIsolation($driver, $isolation))->wouldLeaveNoActiveSuperAdmin(static fn (): null => null))->toBeFalse();
})->with([
    'MySQL REPEATABLE READ' => ['mysql', 'REPEATABLE-READ'],
    'MySQL READ COMMITTED' => ['mysql', 'READ-COMMITTED'],
    'MariaDB SERIALIZABLE' => ['mariadb', 'SERIALIZABLE'],
    'PostgreSQL read committed' => ['pgsql', 'read committed'],
    'PostgreSQL serializable' => ['pgsql', 'serializable'],
]);

it('refuses an isolation level whose snapshot can predate its locks', function (string $driver, ?string $isolation, string $message): void {
    $hasChangeRun = false;

    expect(fn () => guardOnConnection(connectionAtIsolation($driver, $isolation))->wouldLeaveNoActiveSuperAdmin(static function () use (&$hasChangeRun): void {
        $hasChangeRun = true;
    }))->toThrow(LogicException::class, $message)
        ->and($hasChangeRun)->toBeFalse();
})->with([
    'PostgreSQL repeatable read' => ['pgsql', 'repeatable read', 'the [pgsql] connection at isolation level [repeatable read]'],
    'MySQL READ UNCOMMITTED' => ['mysql', 'READ-UNCOMMITTED', 'the [mysql] connection at isolation level [read uncommitted]'],
    'MySQL without an answer' => ['mysql', null, 'the [mysql] connection at isolation level []'],
    'an unknown driver' => ['sqlsrv', 'READ COMMITTED', 'the [sqlsrv] connection at isolation level []'],
]);

it('refuses a connection that is not a Laravel database connection', function (): void {
    $connection = Mockery::mock(ConnectionInterface::class);
    $connection->shouldReceive('transactionLevel')->andReturn(0);

    expect(fn () => guardOnConnection($connection)->wouldLeaveNoActiveSuperAdmin(static fn (): null => null))
        ->toThrow(LogicException::class, 'the [] connection');
});

it('locks every active user\'s role assignments before the first role read', function (): void {
    $events = new ArrayObject;
    $lockingUser = static fn (int $id, array $roleNames): PermissionedFakeUser => new class($id, $roleNames, $events) extends PermissionedFakeUser
    {
        public function __construct(private int $userId, array $roleNames, private ArrayObject $events)
        {
            parent::__construct($userId, $roleNames);
        }

        public function roles(): Relation
        {
            $relation = Mockery::mock(Relation::class);
            $relation->shouldReceive('lockForUpdate')->andReturnUsing(function () use ($relation): Relation {
                $this->events[] = "lock:{$this->userId}";

                return $relation;
            });
            $relation->shouldReceive('get')->andReturn(collect());

            return $relation;
        }

        public function getRoleNames(): array
        {
            $this->events[] = "read:{$this->userId}";

            return parent::getRoleNames();
        }
    };
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([$lockingUser(1, ['super-admin']), $lockingUser(2, ['super-admin'])]));

    $guard->wouldLeaveNoActiveSuperAdmin(static fn (): null => null);

    expect(array_slice($events->getArrayCopy(), 0, 3))->toBe(['lock:1', 'lock:2', 'read:1']);
});

it('runs the caller\'s locks, its own locks, then the authorisation, inside its transaction', function (): void {
    $events = new ArrayObject;
    $admin = new class(1, ['super-admin'], $events) extends PermissionedFakeUser
    {
        public function __construct(int $id, array $roleNames, private ArrayObject $events)
        {
            parent::__construct($id, $roleNames);
        }

        public function roles(): Relation
        {
            $relation = Mockery::mock(Relation::class);
            $relation->shouldReceive('lockForUpdate')->andReturnUsing(function () use ($relation): Relation {
                $this->events[] = 'guard lock';

                return $relation;
            });
            $relation->shouldReceive('get')->andReturn(collect());

            return $relation;
        }
    };
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([$admin]));

    $wouldLeave = $guard->wouldLeaveNoActiveSuperAdmin(
        change: static function () use ($events): void {
            $events[] = 'change';
        },
        lock: static function () use ($events): void {
            $events[] = 'caller lock at level '.DB::transactionLevel();
        },
        authorize: static function () use ($events): void {
            $events[] = 'authorize';
        },
    );

    expect($wouldLeave)->toBeFalse()
        ->and($events->getArrayCopy())->toBe(['caller lock at level 1', 'guard lock', 'authorize', 'change', 'guard lock']);
});

it('rolls back the caller\'s writes when the authorisation refuses', function (): void {
    Schema::create('super_admin_guard_probe', function (Blueprint $table): void {
        $table->string('name')->primary();
    });
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([new PermissionedFakeUser(1, ['super-admin'])]));
    $hasChangeRun = false;

    expect(fn () => $guard->wouldLeaveNoActiveSuperAdmin(
        change: static function () use (&$hasChangeRun): void {
            $hasChangeRun = true;
        },
        lock: static function (): void {
            DB::table('super_admin_guard_probe')->insert(['name' => 'locked']);
        },
        authorize: static function (): void {
            throw new RuntimeException('The actor may no longer change this user.');
        },
    ))->toThrow(RuntimeException::class, 'may no longer change');

    expect($hasChangeRun)->toBeFalse()
        ->and(DB::table('super_admin_guard_probe')->count())->toBe(0)
        ->and(DB::transactionLevel())->toBe(0);

    Schema::drop('super_admin_guard_probe');
});

it('retries the whole guarded transaction after a deadlock, up to its attempts', function (): void {
    $guard = new SuperAdminGuard(resolverForGuardUsers(), activeUsersReturning([new PermissionedFakeUser(1, ['super-admin'])]));
    $preparations = 0;
    $deadlockOnFirstAttempt = static function () use (&$preparations): void {
        $preparations++;

        if ($preparations === 1) {
            throw new RuntimeException('Deadlock found when trying to get lock; try restarting transaction');
        }
    };

    expect($guard->wouldLeaveNoActiveSuperAdmin(static fn (): null => null, lock: $deadlockOnFirstAttempt, attempts: 2))->toBeFalse()
        ->and($preparations)->toBe(2);

    $preparations = 0;

    expect(fn () => $guard->wouldLeaveNoActiveSuperAdmin(static fn (): null => null, lock: $deadlockOnFirstAttempt))
        ->toThrow(RuntimeException::class, 'Deadlock found');
});

it('runs inside another transaction only where the recount reads current rows', function (string $driver, string $isolation): void {
    expect(guardOnConnection(connectionAtIsolation($driver, $isolation, transactionLevel: 1))->wouldLeaveNoActiveSuperAdmin(static fn (): null => null))->toBeFalse();
})->with([
    'MySQL READ COMMITTED' => ['mysql', 'READ-COMMITTED'],
    'MariaDB SERIALIZABLE' => ['mariadb', 'SERIALIZABLE'],
    'PostgreSQL read committed' => ['pgsql', 'read committed'],
    'PostgreSQL serializable' => ['pgsql', 'serializable'],
]);

it('refuses REPEATABLE READ inside another transaction, where an earlier read may have fixed the snapshot', function (string $driver, string $isolation, string $message): void {
    $hasChangeRun = false;

    expect(fn () => guardOnConnection(connectionAtIsolation($driver, $isolation, transactionLevel: 1))->wouldLeaveNoActiveSuperAdmin(static function () use (&$hasChangeRun): void {
        $hasChangeRun = true;
    }))->toThrow(LogicException::class, $message)
        ->and($hasChangeRun)->toBeFalse();
})->with([
    'MySQL' => ['mysql', 'REPEATABLE-READ', 'inside another transaction on the [mysql] connection at isolation level [repeatable read]'],
    'MariaDB' => ['mariadb', 'REPEATABLE-READ', 'inside another transaction on the [mariadb] connection at isolation level [repeatable read]'],
]);
