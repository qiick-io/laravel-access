<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\PermissionVocabularyContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
use Qiick\Access\SuperAdminGuard;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

/**
 * Minimal Eloquent user for the concurrent demotion race. Roles live in a
 * side table so demotion is a real DELETE visible across connections.
 */
final class GuardRaceUser extends Model implements Authenticatable
{
    protected $table = 'guard_race_users';

    public $timestamps = false;

    protected $guarded = [];

    public function getAuthIdentifierName(): string
    {
        return 'id';
    }

    public function getAuthIdentifier(): mixed
    {
        return $this->getKey();
    }

    public function getAuthPasswordName(): string
    {
        return 'password';
    }

    public function getAuthPassword(): string
    {
        return '';
    }

    public function getRememberToken(): ?string
    {
        return null;
    }

    public function setRememberToken($value): void {}

    public function getRememberTokenName(): string
    {
        return 'remember_token';
    }

    /**
     * @return list<string>
     */
    public function getRoleNames(): array
    {
        return $this->roles()->pluck('name')->filter()->values()->all();
    }

    /**
     * @return HasMany<GuardRaceRole, $this>
     */
    public function roles(): HasMany
    {
        return $this->hasMany(GuardRaceRole::class, 'user_id');
    }
}

final class GuardRaceRole extends Model
{
    protected $table = 'guard_race_roles';

    public $timestamps = false;

    protected $guarded = [];
}

final class GuardRaceActiveUsers implements ActiveUsersContract
{
    public function __construct(private readonly ?string $connectionName = null) {}

    public function query(): Builder
    {
        // The roles relation follows the user onto this connection.
        return GuardRaceUser::on($this->connectionName)->where('is_active', true);
    }
}

function createGuardRaceSchema(): void
{
    Schema::dropIfExists('guard_race_roles');
    Schema::dropIfExists('guard_race_users');

    Schema::create('guard_race_users', function (Blueprint $table): void {
        $table->id();
        $table->boolean('is_active')->default(true);
    });

    Schema::create('guard_race_roles', function (Blueprint $table): void {
        $table->id();
        $table->foreignId('user_id')->constrained('guard_race_users')->cascadeOnDelete();
        $table->string('name');
    });
}

/**
 * The package group tables over guard_race_users, and an instance group
 * that makes `$userId` a super-admin. Returns the group id.
 */
function createGuardRaceGroups(int $userId): int
{
    dropGuardRaceGroups();
    config(['access.users_table' => 'guard_race_users', 'access.group_member_model' => GuardRaceUser::class]);
    Schema::create('roles', function (Blueprint $table): void {
        $table->id();
        $table->string('name');
        $table->string('guard_name')->default('web');
        $table->timestamps();
    });
    (require dirname(__DIR__, 2).'/database/migrations/groups/2026_11_22_120000_create_user_groups_tables.php')->up();

    $roleId = DB::table('roles')->insertGetId(['name' => 'super-admin']);
    $groupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'Instance admins', 'is_instance' => true]);
    DB::table('user_group_role')->insert(['user_group_id' => $groupId, 'role_id' => $roleId]);
    DB::table('user_group_user')->insert(['user_group_id' => $groupId, 'user_id' => $userId]);

    return $groupId;
}

function dropGuardRaceGroups(): void
{
    foreach (['user_group_role', 'user_group_user', 'user_groups', 'roles'] as $table) {
        Schema::dropIfExists($table);
    }
}

function seedTwoSuperAdmins(): array
{
    $first = GuardRaceUser::query()->create(['is_active' => true]);
    $second = GuardRaceUser::query()->create(['is_active' => true]);
    GuardRaceRole::query()->create(['user_id' => $first->id, 'name' => 'super-admin']);
    GuardRaceRole::query()->create(['user_id' => $second->id, 'name' => 'super-admin']);

    return [$first->id, $second->id];
}

function makeConcurrencyGuard(?string $connectionName = null): SuperAdminGuard
{
    return new SuperAdminGuard(makeConcurrencyResolver(), new GuardRaceActiveUsers($connectionName));
}

function makeConcurrencyResolver(): EffectivePermissionResolver
{
    $roleCatalog = Mockery::mock(RoleCatalogContract::class);
    $roleCatalog->shouldReceive('superAdminRoleName')->andReturn('super-admin');

    $vocabulary = Mockery::mock(PermissionVocabularyContract::class);
    $vocabulary->shouldReceive('all')->andReturn([]);
    $vocabulary->shouldReceive('isPermission')->andReturn(false);

    $teamContext = Mockery::mock(TeamContextContract::class);
    $teamContext->shouldReceive('currentId')->andReturn(null);

    $registrar = Mockery::mock(PermissionRegistrar::class);
    $registrar->teams = false;
    $registrar->shouldReceive('getRoleClass')->andReturn(Role::class);

    // The package group source: a GuardRaceUser is a member once createGuardRaceGroups() ran.
    $resolver = new EffectivePermissionResolver(
        $roleCatalog,
        new EloquentGroupRoleSource(app('db'), $teamContext, app('config')),
        $vocabulary,
        $teamContext,
        $registrar,
    );

    return $resolver;
}

/** Effective super-admins, direct or through a live group, read fresh. */
function countEffectiveGuardRaceSuperAdmins(): int
{
    $resolver = makeConcurrencyResolver();

    return GuardRaceUser::query()->where('is_active', true)->get()
        ->filter(static fn (GuardRaceUser $user): bool => $resolver->isSuperAdmin($user))->count();
}

/** A pivot-only demotion: the role row goes, the user row is not touched. */
function demoteGuardRaceUser(int $userId, ?string $connectionName = null): void
{
    GuardRaceRole::on($connectionName)->where('user_id', $userId)->where('name', 'super-admin')->delete();
}

function countGuardRaceSuperAdmins(): int
{
    return (int) GuardRaceRole::query()->where('name', 'super-admin')->count();
}

it('resolves super-admins without reading Spatie team state when no grants were preloaded', function (): void {
    createGuardRaceSchema();
    seedTwoSuperAdmins();

    expect(countEffectiveGuardRaceSuperAdmins())->toBe(2);
});

/**
 * Two concurrent demotions of different super-admins must not both commit
 * when that would leave zero. Requires real row locks (MySQL / PostgreSQL).
 */
it('serializes concurrent demotions so at least one active super-admin remains', function (?string $connectionName): void {
    if (! function_exists('pcntl_fork') || ! function_exists('pcntl_waitpid')) {
        $this->markTestSkipped('pcntl is required for the concurrent demotion race');
    }

    $driver = DB::connection()->getDriverName();

    if (! in_array($driver, ['mysql', 'mariadb', 'pgsql'], true)) {
        $this->markTestSkipped('The concurrent demotion race needs MySQL or PostgreSQL row locks');
    }

    if ($connectionName !== null) {
        // The same database under another name: the guard must lock and write there.
        config(["database.connections.{$connectionName}" => config('database.connections.'.DB::getDefaultConnection())]);
    }

    createGuardRaceSchema();
    [$firstId, $secondId] = seedTwoSuperAdmins();
    expect(countGuardRaceSuperAdmins())->toBe(2);

    // Mid-barrier inside $change(): both TXs finish the pre-count, then both
    // demote — the classic write-skew window.
    $readyDir = sys_get_temp_dir().'/qiick-access-sa-ready-'.getmypid();
    @mkdir($readyDir, 0777, true);
    $goPath = $readyDir.'/go';
    @unlink($goPath);

    $waitForSiblingThenDemote = static function (int $userId, string $selfToken) use ($readyDir, $goPath, $connectionName): void {
        file_put_contents($readyDir.'/'.$selfToken, 'ready');
        // Brief sync window: long enough for two unlocked TXs to both pass the
        // pre-count, short enough that a FOR UPDATE holder is not stuck waiting
        // on a sibling that cannot enter until the lock is released.
        $deadline = microtime(true) + 0.25;

        while (microtime(true) < $deadline) {
            $readyCount = (is_file($readyDir.'/child') ? 1 : 0) + (is_file($readyDir.'/parent') ? 1 : 0);

            if ($readyCount >= 2) {
                file_put_contents($goPath, 'go');

                break;
            }

            usleep(5_000);
        }

        $deadline = microtime(true) + 0.25;

        while (! is_file($goPath) && microtime(true) < $deadline) {
            usleep(5_000);
        }

        demoteGuardRaceUser($userId, $connectionName);
    };

    $childPid = pcntl_fork();

    if ($childPid === -1) {
        $this->fail('pcntl_fork failed');
    }

    if ($childPid === 0) {
        try {
            DB::purge(DB::getDefaultConnection());
            DB::purge($connectionName);
            DB::reconnect();
            $guard = makeConcurrencyGuard($connectionName);
            $rolledBack = $guard->wouldLeaveNoActiveSuperAdmin(
                static fn () => $waitForSiblingThenDemote($firstId, 'child'),
            );
            exit($rolledBack ? 10 : 20);
        } catch (Throwable $throwable) {
            fwrite(STDERR, $throwable->getMessage().PHP_EOL);
            exit(30);
        }
    }

    DB::purge(DB::getDefaultConnection());
    DB::purge($connectionName);
    DB::reconnect();
    $guard = makeConcurrencyGuard($connectionName);
    $parentRolledBack = $guard->wouldLeaveNoActiveSuperAdmin(
        static fn () => $waitForSiblingThenDemote($secondId, 'parent'),
    );

    $status = 0;
    pcntl_waitpid($childPid, $status);
    array_map('unlink', glob($readyDir.'/*') ?: []);
    @rmdir($readyDir);

    $childCode = pcntl_wifexited($status) ? pcntl_wexitstatus($status) : 30;

    expect($childCode)->not->toBe(30)
        ->and(countGuardRaceSuperAdmins())->toBeGreaterThanOrEqual(1)
        ->and($parentRolledBack || $childCode === 10)->toBeTrue();

    Schema::dropIfExists('guard_race_roles');
    Schema::dropIfExists('guard_race_users');
})->with([
    'the default connection' => [null],
    'a named connection' => ['guard_named'],
])->group('engines');

it('refuses a real session that reads uncommitted changes', function (): void {
    $connection = DB::connection();
    $unsafeIsolation = match ($connection->getDriverName()) {
        'pgsql' => 'SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ UNCOMMITTED',
        'mysql', 'mariadb' => 'SET SESSION TRANSACTION ISOLATION LEVEL READ UNCOMMITTED',
        default => null,
    };

    if ($unsafeIsolation === null) {
        $this->markTestSkipped('Only MySQL, MariaDB and PostgreSQL have a session isolation level to refuse.');
    }

    createGuardRaceSchema();
    seedTwoSuperAdmins();
    $connection->statement($unsafeIsolation);

    try {
        expect(fn () => makeConcurrencyGuard()->wouldLeaveNoActiveSuperAdmin(static fn (): null => null))
            ->toThrow(LogicException::class, 'could read uncommitted changes');
    } finally {
        DB::purge();
        Schema::dropIfExists('guard_race_roles');
        Schema::dropIfExists('guard_race_users');
    }
})->group('engines');

it('probes the isolation level on the primary of a split read / write connection', function (): void {
    $default = DB::connection();
    $unsafeIsolation = match ($default->getDriverName()) {
        'pgsql' => 'SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ UNCOMMITTED',
        'mysql', 'mariadb' => 'SET SESSION TRANSACTION ISOLATION LEVEL READ UNCOMMITTED',
        default => null,
    };

    if ($unsafeIsolation === null) {
        $this->markTestSkipped('Only MySQL, MariaDB and PostgreSQL have a session isolation level to probe.');
    }

    // The same server as reader and writer, but two PDO sessions.
    $connectionConfig = config('database.connections.'.DB::getDefaultConnection());
    config(['database.connections.guard_split' => [
        ...$connectionConfig,
        'read' => ['host' => [$connectionConfig['host']]],
        'write' => ['host' => [$connectionConfig['host']]],
    ]]);
    createGuardRaceSchema();
    seedTwoSuperAdmins();

    try {
        DB::connection('guard_split')->getReadPdo()->exec($unsafeIsolation);

        // The replica session's level is not the one the transaction runs at.
        expect(makeConcurrencyGuard('guard_split')->wouldLeaveNoActiveSuperAdmin(static fn (): null => null))->toBeFalse();

        DB::connection('guard_split')->getPdo()->exec($unsafeIsolation);

        expect(fn () => makeConcurrencyGuard('guard_split')->wouldLeaveNoActiveSuperAdmin(static fn (): null => null))
            ->toThrow(LogicException::class, 'could read uncommitted changes');
    } finally {
        DB::purge('guard_split');
        Schema::dropIfExists('guard_race_roles');
        Schema::dropIfExists('guard_race_users');
    }
})->group('engines');

/**
 * The authorisation's plain read must come after the guard's locks: on
 * InnoDB REPEATABLE READ the first plain read fixes the snapshot, so one
 * taken while a concurrent demotion still holds its locks would hide it from
 * the recount, and both demotions would commit.
 */
it('authorises after its locks, so the recount sees a demotion committed while it waited', function (): void {
    if (! function_exists('pcntl_fork') || ! function_exists('pcntl_waitpid')) {
        $this->markTestSkipped('pcntl is required for the concurrent demotion race');
    }

    if (! in_array(DB::connection()->getDriverName(), ['mysql', 'mariadb', 'pgsql'], true)) {
        $this->markTestSkipped('The ordering race needs MySQL or PostgreSQL row locks');
    }

    createGuardRaceSchema();
    Schema::dropIfExists('guard_race_anchors');
    Schema::create('guard_race_anchors', function (Blueprint $table): void {
        $table->increments('id');
    });
    DB::table('guard_race_anchors')->insert(['id' => 1]);
    [$firstId, $secondId] = seedTwoSuperAdmins();
    $signalPath = sys_get_temp_dir().'/qiick-access-sa-order-'.getmypid();
    @unlink($signalPath);

    $childPid = pcntl_fork();

    if ($childPid === -1) {
        $this->fail('pcntl_fork failed');
    }

    if ($childPid === 0) {
        try {
            DB::purge(DB::getDefaultConnection());
            DB::reconnect();
            // Demote the second admin and hold every lock a while before committing.
            $rolledBack = makeConcurrencyGuard()->wouldLeaveNoActiveSuperAdmin(static function () use ($secondId, $signalPath): void {
                demoteGuardRaceUser($secondId);
                file_put_contents($signalPath, 'locked');
                usleep(800_000);
            });
            exit($rolledBack ? 10 : 20);
        } catch (Throwable $throwable) {
            fwrite(STDERR, $throwable->getMessage().PHP_EOL);
            exit(30);
        }
    }

    $deadline = microtime(true) + 5;

    while (! is_file($signalPath) && microtime(true) < $deadline) {
        usleep(5_000);
    }

    DB::purge(DB::getDefaultConnection());
    DB::reconnect();
    $superAdminsSeenByAuthorisation = null;
    $parentRolledBack = makeConcurrencyGuard()->wouldLeaveNoActiveSuperAdmin(
        change: static fn () => demoteGuardRaceUser($firstId),
        // Locking reads only: the anchor is free, so this does not wait for the child.
        lock: static fn () => DB::table('guard_race_anchors')->where('id', 1)->lockForUpdate()->first(),
        // A plain read, the first of the transaction: it runs after the guard waited for the child.
        authorize: static function () use (&$superAdminsSeenByAuthorisation): void {
            $superAdminsSeenByAuthorisation = countGuardRaceSuperAdmins();
        },
    );

    $status = 0;
    pcntl_waitpid($childPid, $status);
    @unlink($signalPath);
    $childCode = pcntl_wifexited($status) ? pcntl_wexitstatus($status) : 30;

    try {
        expect($childCode)->toBe(20)
            ->and($superAdminsSeenByAuthorisation)->toBe(1)
            ->and($parentRolledBack)->toBeTrue()
            ->and(countGuardRaceSuperAdmins())->toBe(1);
    } finally {
        Schema::dropIfExists('guard_race_anchors');
        Schema::dropIfExists('guard_race_roles');
        Schema::dropIfExists('guard_race_users');
    }
})->group('engines');

/**
 * Two-session race with the guard nested in an outer transaction that has
 * already read (Codex's repros): the child, at its session default, makes a
 * guarded change and holds its locks; meanwhile the parent runs
 * `$parentStatements`, opens its transaction, reads, then demotes the first
 * admin through the nested guard. The child's change is a direct demotion of
 * the second admin (`pivot`) or the soft-delete of the instance group that
 * makes the second admin a super-admin (`group`).
 *
 * @param  list<string>  $parentStatements
 * @return array{parent: string, childCode: int, superAdminsLeft: int}
 */
function raceNestedDemotions(array $parentStatements, string $childChange): array
{
    createGuardRaceSchema();
    [$firstId, $secondId] = seedTwoSuperAdmins();
    $groupId = null;

    if ($childChange === 'group') {
        demoteGuardRaceUser($secondId);
        $groupId = createGuardRaceGroups($secondId);
    }

    expect(countEffectiveGuardRaceSuperAdmins())->toBe(2);
    $signalPath = sys_get_temp_dir().'/qiick-access-sa-nested-'.getmypid();
    @unlink($signalPath);
    $childPid = pcntl_fork();

    if ($childPid === 0) {
        try {
            DB::purge(DB::getDefaultConnection());
            DB::reconnect();
            $rolledBack = makeConcurrencyGuard()->wouldLeaveNoActiveSuperAdmin(static function () use ($secondId, $groupId, $signalPath): void {
                if ($groupId === null) {
                    demoteGuardRaceUser($secondId);
                } else {
                    DB::table('user_groups')->where('id', $groupId)->update(['deleted_at' => now()]);
                }

                file_put_contents($signalPath, 'locked');
                usleep(800_000);
            });
            exit($rolledBack ? 10 : 20);
        } catch (Throwable $throwable) {
            fwrite(STDERR, $throwable->getMessage().PHP_EOL);
            exit(30);
        }
    }

    $deadline = microtime(true) + 5;

    while (! is_file($signalPath) && microtime(true) < $deadline) {
        usleep(5_000);
    }

    DB::purge(DB::getDefaultConnection());
    DB::reconnect();

    foreach ($parentStatements as $statement) {
        DB::statement($statement);
    }

    DB::beginTransaction();
    // The outer transaction reads first, as a test transaction or a caller would.
    countGuardRaceSuperAdmins();

    try {
        $parent = makeConcurrencyGuard()->wouldLeaveNoActiveSuperAdmin(
            change: static fn () => demoteGuardRaceUser($firstId),
            authorize: static fn () => countGuardRaceSuperAdmins(),
        ) ? 'rolled back' : 'committed';
        DB::commit();
    } catch (Throwable $throwable) {
        DB::rollBack();
        // The mutex's own 40001, or the engine's (Laravel wraps it in a DeadlockException).
        $isSerializationFailure = (string) $throwable->getCode() === '40001' || str_contains($throwable->getMessage(), 'SQLSTATE[40001]');
        $parent = $isSerializationFailure ? 'serialization failure' : $throwable::class.': '.$throwable->getMessage();
    }

    $status = 0;
    pcntl_waitpid($childPid, $status);
    @unlink($signalPath);
    DB::purge();

    return [
        'parent' => $parent,
        'childCode' => pcntl_wifexited($status) ? pcntl_wexitstatus($status) : 30,
        'superAdminsLeft' => countEffectiveGuardRaceSuperAdmins(),
    ];
}

it('keeps a super-admin when the guard runs nested at any committed level', function (string $driver, array $parentStatements, string $childChange, array $parentOutcomes): void {
    if (! function_exists('pcntl_fork')) {
        $this->markTestSkipped('pcntl is required for the concurrent demotion race');
    }

    if (! str_contains($driver, DB::connection()->getDriverName())) {
        $this->markTestSkipped("This race runs on {$driver}.");
    }

    try {
        $race = raceNestedDemotions($parentStatements, $childChange);

        // The child's change commits; the parent's demotion never does on top of it.
        expect($race['childCode'])->toBe(20)
            ->and($race['parent'])->toBeIn($parentOutcomes)
            ->and($race['superAdminsLeft'])->toBe(1);
    } finally {
        DB::purge();
        dropGuardRaceGroups();
        Schema::dropIfExists('guard_race_roles');
        Schema::dropIfExists('guard_race_users');
    }
})->with([
    // The outer snapshot predates the child's commit only where the level keeps it.
    'READ COMMITTED, MySQL / MariaDB' => ['mysql mariadb', ['SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED'], 'pivot', ['rolled back']],
    'READ COMMITTED, PostgreSQL' => ['pgsql', ['SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ COMMITTED'], 'pivot', ['rolled back']],
    'session REPEATABLE READ, MySQL / MariaDB' => ['mysql mariadb', ['SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ'], 'pivot', ['serialization failure']],
    'session REPEATABLE READ, group soft-delete, MySQL / MariaDB' => ['mysql mariadb', ['SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ'], 'group', ['serialization failure']],
    // Codex 1: the session reports READ COMMITTED while this transaction runs REPEATABLE READ.
    'one-shot REPEATABLE READ over a READ COMMITTED session, MySQL / MariaDB' => ['mysql mariadb', ['SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED', 'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ'], 'pivot', ['serialization failure']],
    'one-shot READ UNCOMMITTED, MySQL / MariaDB' => ['mysql mariadb', ['SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED', 'SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED'], 'pivot', ['rolled back', 'serialization failure']],
    'session REPEATABLE READ, PostgreSQL' => ['pgsql', ['SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL REPEATABLE READ'], 'pivot', ['serialization failure']],
    // Codex 2: a SERIALIZABLE caller against a READ COMMITTED group soft-delete.
    'SERIALIZABLE against a group soft-delete, PostgreSQL' => ['pgsql', ['SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE'], 'group', ['serialization failure']],
])->group('engines');
