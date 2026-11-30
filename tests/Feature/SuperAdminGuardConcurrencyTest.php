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
