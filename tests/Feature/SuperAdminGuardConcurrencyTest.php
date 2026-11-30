<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\PermissionVocabularyContract;
use Qiick\Access\Contracts\RoleCatalogContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\SuperAdminGuard;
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
        $table->increments('id');
        $table->boolean('is_active')->default(true);
    });

    Schema::create('guard_race_roles', function (Blueprint $table): void {
        $table->increments('id');
        $table->unsignedInteger('user_id');
        $table->string('name');
        $table->foreign('user_id')->references('id')->on('guard_race_users')->cascadeOnDelete();
    });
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

    $resolver = new EffectivePermissionResolver(
        $roleCatalog,
        $groupRoles,
        $vocabulary,
        $teamContext,
        $registrar,
    );

    return new SuperAdminGuard($resolver, new GuardRaceActiveUsers($connectionName));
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

it('refuses a real session whose isolation level could hide a concurrent demotion', function (): void {
    $connection = DB::connection();
    $unsafeIsolation = match ($connection->getDriverName()) {
        'pgsql' => 'SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL REPEATABLE READ',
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
            ->toThrow(LogicException::class, 'could read an older snapshot');
    } finally {
        DB::purge();
        Schema::dropIfExists('guard_race_roles');
        Schema::dropIfExists('guard_race_users');
    }
})->group('engines');

it('probes the isolation level on the primary of a split read / write connection', function (): void {
    $default = DB::connection();
    $unsafeIsolation = match ($default->getDriverName()) {
        'pgsql' => 'SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL REPEATABLE READ',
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
            ->toThrow(LogicException::class, 'could read an older snapshot');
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
 * already read: the child demotes the second admin and holds its locks, the
 * parent opens its transaction, reads, then demotes the first admin through
 * the guard. Returns the parent's verdict, the child's exit code and the
 * super-admins left, with the outer transaction committed.
 *
 * @return array{parentRolledBack: bool, childCode: int, superAdminsLeft: int}
 */
function raceNestedDemotions(string $isolationStatement): array
{
    createGuardRaceSchema();
    [$firstId, $secondId] = seedTwoSuperAdmins();
    $signalPath = sys_get_temp_dir().'/qiick-access-sa-nested-'.getmypid();
    @unlink($signalPath);
    $childPid = pcntl_fork();

    if ($childPid === 0) {
        try {
            DB::purge(DB::getDefaultConnection());
            DB::reconnect();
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
    DB::statement($isolationStatement);
    DB::beginTransaction();
    // The outer transaction reads first, as a test transaction or a caller would.
    countGuardRaceSuperAdmins();
    $parentRolledBack = makeConcurrencyGuard()->wouldLeaveNoActiveSuperAdmin(
        change: static fn () => demoteGuardRaceUser($firstId),
        lock: static fn () => null,
        authorize: static fn () => countGuardRaceSuperAdmins(),
    );
    $outerLevel = DB::transactionLevel();
    DB::commit();

    $status = 0;
    pcntl_waitpid($childPid, $status);
    @unlink($signalPath);

    expect($outerLevel)->toBe(1);

    return [
        'parentRolledBack' => $parentRolledBack,
        'childCode' => pcntl_wifexited($status) ? pcntl_wexitstatus($status) : 30,
        'superAdminsLeft' => countGuardRaceSuperAdmins(),
    ];
}

it('runs nested at READ COMMITTED and still sees a demotion committed while it waited', function (): void {
    if (! function_exists('pcntl_fork')) {
        $this->markTestSkipped('pcntl is required for the concurrent demotion race');
    }

    $readCommitted = match (DB::connection()->getDriverName()) {
        'pgsql' => 'SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ COMMITTED',
        'mysql', 'mariadb' => 'SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED',
        default => null,
    };

    if ($readCommitted === null) {
        $this->markTestSkipped('The nested race needs MySQL, MariaDB or PostgreSQL row locks');
    }

    try {
        $race = raceNestedDemotions($readCommitted);

        // The child's demotion commits; the parent's would leave none, so only its savepoint rolls back.
        expect($race)->toBe(['parentRolledBack' => true, 'childCode' => 20, 'superAdminsLeft' => 1]);
    } finally {
        DB::purge();
        Schema::dropIfExists('guard_race_roles');
        Schema::dropIfExists('guard_race_users');
    }
})->group('engines');

it('refuses to run nested at REPEATABLE READ, where the outer read fixed the snapshot', function (): void {
    $repeatableRead = match (DB::connection()->getDriverName()) {
        'pgsql' => 'SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL REPEATABLE READ',
        'mysql', 'mariadb' => 'SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ',
        default => null,
    };

    if ($repeatableRead === null) {
        $this->markTestSkipped('Only MySQL, MariaDB and PostgreSQL have a session isolation level to refuse.');
    }

    createGuardRaceSchema();
    seedTwoSuperAdmins();
    DB::statement($repeatableRead);
    DB::beginTransaction();

    try {
        countGuardRaceSuperAdmins();

        expect(fn () => makeConcurrencyGuard()->wouldLeaveNoActiveSuperAdmin(static fn (): null => null))
            ->toThrow(LogicException::class, 'could read an older snapshot')
            ->and(DB::transactionLevel())->toBe(1);
    } finally {
        DB::rollBack();
        DB::purge();
        Schema::dropIfExists('guard_race_roles');
        Schema::dropIfExists('guard_race_users');
    }
})->group('engines');
