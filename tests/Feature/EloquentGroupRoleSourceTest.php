<?php

declare(strict_types=1);

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Query\Grammars\MySqlGrammar;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Laravel\EloquentGroupRoleSource;
use Qiick\Access\Laravel\NoTeamContext;
use Qiick\Access\Tests\Support\FakeAuthenticatable;
use Qiick\Access\Tests\Support\SpatieUser;
use Spatie\Permission\Models\Role;

beforeEach(function (): void {
    // user_group_user.user_id points at this model's table only.
    config()->set('auth.providers.users.model', SpatieUser::class);

    Schema::create('user_groups', function (Blueprint $table): void {
        $table->id();
        $table->uuid('public_id');
        $table->string('name');
        $table->json('metadata')->nullable();
        $table->uuid('organisation_id')->nullable();
        $table->boolean('is_instance')->default(false);
        $table->softDeletes();
    });
    Schema::create('user_group_user', function (Blueprint $table): void {
        $table->unsignedBigInteger('user_id');
        $table->unsignedBigInteger('user_group_id');
        $table->dateTime('starts_at')->nullable();
        $table->dateTime('expires_at')->nullable();
    });
    Schema::create('user_group_role', function (Blueprint $table): void {
        $table->unsignedBigInteger('user_group_id');
        $table->unsignedBigInteger('role_id');
    });
});

afterEach(function (): void {
    Schema::dropIfExists('user_group_role');
    Schema::dropIfExists('user_group_user');
    Schema::dropIfExists('user_groups');
});

it('binds EloquentGroupRoleSource as the default GroupRoleSourceContract', function (): void {
    expect(app(GroupRoleSourceContract::class))->toBeInstanceOf(EloquentGroupRoleSource::class);
});

it('returns role ids from active groups the user belongs to', function (): void {
    $connection = app('db')->connection();
    $connection->table('user_groups')->insert([
        'id' => 1,
        'public_id' => '11111111-1111-7111-8111-111111111111',
        'name' => 'ops',
        'organisation_id' => null,
        'is_instance' => false,
        'deleted_at' => null,
    ]);
    $connection->table('user_group_user')->insert([
        'user_id' => 10,
        'user_group_id' => 1,
        'expires_at' => null,
    ]);
    $connection->table('user_group_role')->insert([
        ['user_group_id' => 1, 'role_id' => 3],
        ['user_group_id' => 1, 'role_id' => 2],
    ]);

    $roleIds = app(GroupRoleSourceContract::class)->roleIdsFor((new SpatieUser)->forceFill(['id' => 10]));

    expect($roleIds)->toBe([2, 3]);
})->group('engines');

it('excludes soft-deleted groups so they grant nothing (C7)', function (): void {
    $connection = app('db')->connection();
    $connection->table('user_groups')->insert([
        [
            'id' => 1,
            'public_id' => '11111111-1111-7111-8111-111111111111',
            'name' => 'live',
            'organisation_id' => null,
            'is_instance' => false,
            'deleted_at' => null,
        ],
        [
            'id' => 2,
            'public_id' => '22222222-2222-7222-8222-222222222222',
            'name' => 'trashed',
            'organisation_id' => null,
            'is_instance' => false,
            'deleted_at' => now(),
        ],
    ]);
    $connection->table('user_group_user')->insert([
        ['user_id' => 10, 'user_group_id' => 1, 'expires_at' => null],
        ['user_id' => 10, 'user_group_id' => 2, 'expires_at' => null],
    ]);
    $connection->table('user_group_role')->insert([
        ['user_group_id' => 1, 'role_id' => 5],
        ['user_group_id' => 2, 'role_id' => 99],
    ]);

    $roleIds = app(GroupRoleSourceContract::class)->roleIdsFor((new SpatieUser)->forceFill(['id' => 10]));

    expect($roleIds)->toBe([5])
        ->and($roleIds)->not->toContain(99);
})->group('engines');

it('ignores memberships whose expires_at is in the past (AC15)', function (): void {
    $this->travelTo(new DateTimeImmutable('2026-11-22T12:00:00Z'));

    $connection = app('db')->connection();
    $connection->table('user_groups')->insert([
        [
            'id' => 1,
            'public_id' => '11111111-1111-7111-8111-111111111111',
            'name' => 'current',
            'organisation_id' => null,
            'is_instance' => false,
            'deleted_at' => null,
        ],
        [
            'id' => 2,
            'public_id' => '22222222-2222-7222-8222-222222222222',
            'name' => 'expired',
            'organisation_id' => null,
            'is_instance' => false,
            'deleted_at' => null,
        ],
        [
            'id' => 3,
            'public_id' => '33333333-3333-7333-8333-333333333333',
            'name' => 'future',
            'organisation_id' => null,
            'is_instance' => false,
            'deleted_at' => null,
        ],
    ]);
    $connection->table('user_group_user')->insert([
        ['user_id' => 10, 'user_group_id' => 1, 'expires_at' => null],
        ['user_id' => 10, 'user_group_id' => 2, 'expires_at' => '2026-11-22 11:59:59'],
        ['user_id' => 10, 'user_group_id' => 3, 'expires_at' => '2026-11-22 12:00:01'],
    ]);
    $connection->table('user_group_role')->insert([
        ['user_group_id' => 1, 'role_id' => 1],
        ['user_group_id' => 2, 'role_id' => 2],
        ['user_group_id' => 3, 'role_id' => 3],
    ]);

    $roleIds = app(GroupRoleSourceContract::class)->roleIdsFor((new SpatieUser)->forceFill(['id' => 10]));

    expect($roleIds)->toBe([1, 3])
        ->and($roleIds)->not->toContain(2);
})->group('engines');

it('gives no instance role, so no super-admin, through an expired instance membership (AC15)', function (): void {
    $this->travelTo(new DateTimeImmutable('2026-11-22T12:00:00Z'));
    config()->set('auth.providers.users.model', SpatieUser::class);

    $connection = app('db')->connection();
    $connection->table('user_groups')->insert(['id' => 1, 'public_id' => '11111111-1111-7111-8111-111111111111', 'name' => 'instance-admins', 'organisation_id' => null, 'is_instance' => true, 'deleted_at' => null]);
    $connection->table('user_group_user')->insert(['user_id' => 10, 'user_group_id' => 1, 'expires_at' => '2026-11-22 11:59:59']);
    $connection->table('user_group_role')->insert(['user_group_id' => 1, 'role_id' => 1]);
    $member = (new SpatieUser)->forceFill(['id' => 10]);
    $source = app(GroupRoleSourceContract::class);

    expect($source->instanceRoleIdsFor($member))->toBe([])
        ->and($source->roleIdsFor($member))->toBe([]);

    $connection->table('user_group_user')->update(['expires_at' => '2026-11-22 12:00:01']);

    expect($source->instanceRoleIdsFor($member))->toBe([1]);
})->group('engines');

it('grants group roles from the start instant until the expiry instant', function (): void {
    $startsAt = now('UTC')->startOfSecond();
    $expiresAt = $startsAt->copy()->addMinute();

    DB::table('user_groups')->insert([
        'id' => 1,
        'public_id' => '11111111-1111-7111-8111-111111111111',
        'name' => 'scheduled instance group',
        'is_instance' => true,
    ]);
    DB::table('user_group_user')->insert([
        'user_id' => 10,
        'user_group_id' => 1,
        'starts_at' => $startsAt,
        'expires_at' => $expiresAt,
    ]);
    DB::table('user_group_role')->insert(['user_group_id' => 1, 'role_id' => 5]);
    $member = (new SpatieUser)->forceFill(['id' => 10]);
    $source = app(EloquentGroupRoleSource::class);
    $originalTimezone = date_default_timezone_get();

    date_default_timezone_set('Europe/Berlin');

    try {
        $this->travelTo($startsAt->copy()->subSecond());

        expect($source->roleIdsFor($member))->toBe([])
            ->and($source->instanceRoleIdsFor($member))->toBe([])
            ->and($source->allRoleIdsFor($member))->toBe([]);

        $this->travelTo($startsAt);

        expect($source->roleIdsFor($member))->toBe([5])
            ->and($source->instanceRoleIdsFor($member))->toBe([5])
            ->and($source->allRoleIdsFor($member))->toBe([5]);

        $this->travelTo($expiresAt);

        expect($source->roleIdsFor($member))->toBe([])
            ->and($source->instanceRoleIdsFor($member))->toBe([])
            ->and($source->allRoleIdsFor($member))->toBe([]);
    } finally {
        date_default_timezone_set($originalTimezone);
    }
})->group('engines');

it('returns an empty list when the user has no group memberships', function (): void {
    expect(app(GroupRoleSourceContract::class)->roleIdsFor((new SpatieUser)->forceFill(['id' => 1])))->toBe([]);
})->group('engines');

it('fails closed when the role definition boundary cannot be resolved', function (mixed $roleClass, mixed $roleOrganisationColumn): void {
    config()->set('permission.teams', true);
    config()->set('permission.models.role', $roleClass);
    config()->set('permission.column_names.team_foreign_key', $roleOrganisationColumn);
    DB::table('user_groups')->insert(['id' => 1, 'public_id' => '11111111-1111-7111-8111-111111111111', 'name' => 'ops']);
    DB::table('user_group_user')->insert(['user_id' => 10, 'user_group_id' => 1]);
    DB::table('user_group_role')->insert(['user_group_id' => 1, 'role_id' => 1]);

    expect(app(GroupRoleSourceContract::class)->roleIdsFor((new SpatieUser)->forceFill(['id' => 10])))->toBe([]);
})->with([
    'missing role class' => [null, 'organisation_id'],
    'invalid role class' => [stdClass::class, 'organisation_id'],
    'invalid role organisation column' => [Role::class, 0],
])->group('engines');

it('scopes organisation groups to the current team and always includes instance groups', function (): void {
    $connection = app('db')->connection();
    $connection->table('user_groups')->insert([
        [
            'id' => 1,
            'public_id' => '11111111-1111-7111-8111-111111111111',
            'name' => 'instance-admins',
            'organisation_id' => null,
            'is_instance' => true,
            'deleted_at' => null,
        ],
        [
            'id' => 2,
            'public_id' => '22222222-2222-7222-8222-222222222222',
            'name' => 'org-a',
            'organisation_id' => 'aaaaaaaa-aaaa-7aaa-8aaa-aaaaaaaaaaaa',
            'is_instance' => false,
            'deleted_at' => null,
        ],
        [
            'id' => 3,
            'public_id' => '33333333-3333-7333-8333-333333333333',
            'name' => 'org-b',
            'organisation_id' => 'bbbbbbbb-bbbb-7bbb-8bbb-bbbbbbbbbbbb',
            'is_instance' => false,
            'deleted_at' => null,
        ],
    ]);
    $connection->table('user_group_user')->insert([
        ['user_id' => 10, 'user_group_id' => 1, 'expires_at' => null],
        ['user_id' => 10, 'user_group_id' => 2, 'expires_at' => null],
        ['user_id' => 10, 'user_group_id' => 3, 'expires_at' => null],
    ]);
    $connection->table('user_group_role')->insert([
        ['user_group_id' => 1, 'role_id' => 1],
        ['user_group_id' => 2, 'role_id' => 2],
        ['user_group_id' => 3, 'role_id' => 3],
    ]);

    $teamContext = Mockery::mock(TeamContextContract::class);
    $teamContext->shouldReceive('currentId')->andReturn('aaaaaaaa-aaaa-7aaa-8aaa-aaaaaaaaaaaa');

    $source = new EloquentGroupRoleSource(app('db'), $teamContext, app('config'));
    $user = (new SpatieUser)->forceFill(['id' => 10]);

    expect($source->roleIdsFor($user))->toBe([1, 2])
        ->and($source->instanceRoleIdsFor($user))->toBe([1])
        ->and($source->instanceRoleIdsFor($user))->not->toContain(2);
})->group('engines');

it('does not treat organisation-group roles as instance super-admin sources', function (): void {
    $connection = app('db')->connection();
    $connection->table('user_groups')->insert([
        'id' => 1,
        'public_id' => '11111111-1111-7111-8111-111111111111',
        'name' => 'org-sa',
        'organisation_id' => 'aaaaaaaa-aaaa-7aaa-8aaa-aaaaaaaaaaaa',
        'is_instance' => false,
        'deleted_at' => null,
    ]);
    $connection->table('user_group_user')->insert([
        'user_id' => 10,
        'user_group_id' => 1,
        'expires_at' => null,
    ]);
    $connection->table('user_group_role')->insert([
        'user_group_id' => 1,
        'role_id' => 99,
    ]);

    $source = new EloquentGroupRoleSource(app('db'), new NoTeamContext, app('config'));

    expect($source->roleIdsFor((new SpatieUser)->forceFill(['id' => 10])))->toBe([])
        ->and($source->instanceRoleIdsFor((new SpatieUser)->forceFill(['id' => 10])))->toBe([]);
})->group('engines');

it('gives group roles only to the member model, not to another principal with the same id', function (): void {
    $connection = app('db')->connection();
    $connection->table('user_groups')->insert([
        'id' => 1,
        'public_id' => '11111111-1111-7111-8111-111111111111',
        'name' => 'instance-admins',
        'organisation_id' => null,
        'is_instance' => true,
        'deleted_at' => null,
    ]);
    $connection->table('user_group_user')->insert(['user_id' => 10, 'user_group_id' => 1, 'expires_at' => null]);
    $connection->table('user_group_role')->insert(['user_group_id' => 1, 'role_id' => 1]);

    $otherGuardPrincipal = new class(10) implements Authenticatable
    {
        public function __construct(private readonly int $id) {}

        public function getAuthIdentifierName(): string
        {
            return 'id';
        }

        public function getAuthIdentifier(): int
        {
            return $this->id;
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
    };
    $source = app(GroupRoleSourceContract::class);

    expect($source->instanceRoleIdsFor((new SpatieUser)->forceFill(['id' => 10])))->toBe([1])
        ->and($source->instanceRoleIdsFor($otherGuardPrincipal))->toBe([])
        ->and($source->roleIdsFor($otherGuardPrincipal))->toBe([]);

    // Even configured as the member model, a non-Eloquent principal carries
    // no connection to compare, so it gets nothing.
    config()->set('access.group_member_model', $otherGuardPrincipal::class);

    expect($source->instanceRoleIdsFor($otherGuardPrincipal))->toBe([])
        ->and($source->instanceRoleIdsFor((new SpatieUser)->forceFill(['id' => 10])))->toBe([]);

    config()->set('access.group_member_model', null);
    config()->set('auth.providers.users.model', null);

    expect($source->instanceRoleIdsFor((new SpatieUser)->forceFill(['id' => 10])))->toBe([]);
})->group('engines');

/**
 * A subclass of the member model on its own table: another principal.
 */
final class OwnTableAdmin extends SpatieUser
{
    protected $table = 'admins';
}

it('gives no group roles to a subclass of the member model that has its own table', function (): void {
    config()->set('auth.providers.users.model', SpatieUser::class);

    $connection = app('db')->connection();
    $connection->table('user_groups')->insert([
        'id' => 1,
        'public_id' => '11111111-1111-7111-8111-111111111111',
        'name' => 'instance-admins',
        'organisation_id' => null,
        'is_instance' => true,
        'deleted_at' => null,
    ]);
    $connection->table('user_group_user')->insert(['user_id' => 1, 'user_group_id' => 1, 'expires_at' => null]);
    $connection->table('user_group_role')->insert(['user_group_id' => 1, 'role_id' => 1]);

    // Another connection name, even to the same database, is another principal.
    config()->set('database.connections.replica', config('database.connections.'.config('database.default')));
    $user = (new SpatieUser)->forceFill(['id' => 1]);
    $sameTableSubclass = (new class extends SpatieUser {})->forceFill(['id' => 1]);
    $ownTableAdmin = (new OwnTableAdmin)->forceFill(['id' => 1]);
    $otherConnectionUser = (new SpatieUser)->setConnection('replica')->forceFill(['id' => 1]);
    $source = app(GroupRoleSourceContract::class);

    expect($source->instanceRoleIdsFor($user))->toBe([1])
        // Exactly the member class: an STI product configures the subclass.
        ->and($source->instanceRoleIdsFor($sameTableSubclass))->toBe([])
        ->and($source->instanceRoleIdsFor($ownTableAdmin))->toBe([])
        ->and($source->roleIdsFor($ownTableAdmin))->toBe([])
        ->and($source->instanceRoleIdsFor($otherConnectionUser))->toBe([])
        ->and($source->instanceRoleIdsFor(new FakeAuthenticatable(1)))->toBe([]);
})->group('engines');

it('gives group roles to a user loaded from the database (beta.1 regression)', function (): void {
    config()->set('auth.providers.users.model', SpatieUser::class);
    Schema::dropIfExists('users');
    Schema::create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email')->nullable();
    });

    $connection = app('db')->connection();
    $connection->table('users')->insert(['id' => 1, 'email' => 'member@example.com']);
    $connection->table('user_groups')->insert([
        ['id' => 1, 'public_id' => '11111111-1111-7111-8111-111111111111', 'name' => 'instance-admins', 'organisation_id' => null, 'is_instance' => true, 'deleted_at' => null],
        ['id' => 2, 'public_id' => '22222222-2222-7222-8222-222222222222', 'name' => 'editors', 'organisation_id' => null, 'is_instance' => false, 'deleted_at' => null],
    ]);
    $connection->table('user_group_user')->insert([
        ['user_id' => 1, 'user_group_id' => 1, 'expires_at' => null],
        ['user_id' => 1, 'user_group_id' => 2, 'expires_at' => null],
    ]);
    $connection->table('user_group_role')->insert([['user_group_id' => 1, 'role_id' => 1], ['user_group_id' => 2, 'role_id' => 2]]);

    // Loaded models carry their connection name; a new instance of the member
    // model has none. Both mean the same connection.
    $loadedUser = SpatieUser::query()->findOrFail(1);
    $source = app(GroupRoleSourceContract::class);

    expect($loadedUser->getConnectionName())->not->toBeNull()
        ->and($source->instanceRoleIdsFor($loadedUser))->toBe([1])
        ->and($source->roleIdsFor($loadedUser))->toBe([1, 2]);

    Schema::drop('users');
})->group('engines');

/**
 * The member model on its own database: a tenant user whose id happens to
 * match a member of the groups on the default connection.
 */
final class TenantUser extends SpatieUser
{
    protected $connection = 'tenant';
}

it('never reads the default connection memberships for a user of another database', function (): void {
    // A second real database next to the engine under test.
    $tenantDatabase = tempnam(sys_get_temp_dir(), 'access-tenant-');
    config()->set('database.connections.tenant', ['driver' => 'sqlite', 'database' => $tenantDatabase, 'prefix' => '']);
    Schema::connection('tenant')->create('users', function (Blueprint $table): void {
        $table->id();
        $table->string('email')->nullable();
    });
    DB::connection('tenant')->table('users')->insert(['id' => 1, 'email' => 'tenant@example.com']);

    $connection = app('db')->connection();
    $connection->table('user_groups')->insert(['id' => 1, 'public_id' => '11111111-1111-7111-8111-111111111111', 'name' => 'instance-admins', 'organisation_id' => null, 'is_instance' => true, 'deleted_at' => null]);
    $connection->table('user_group_user')->insert(['user_id' => 1, 'user_group_id' => 1, 'expires_at' => null]);
    $connection->table('user_group_role')->insert(['user_group_id' => 1, 'role_id' => 1]);

    // Member model and user agree on the tenant connection; the group tables
    // live on the default one, so user 1 there is somebody else.
    config()->set('access.group_member_model', TenantUser::class);
    $tenantUser = TenantUser::query()->findOrFail(1);
    $source = app(GroupRoleSourceContract::class);

    expect($source->instanceRoleIdsFor($tenantUser))->toBe([])
        ->and($source->roleIdsFor($tenantUser))->toBe([]);

    // A rerouted instance also needs its configured model to belong to this dataset.
    $tenantUser->setConnection($connection->getName());
    expect($source->instanceRoleIdsFor($tenantUser))->toBe([])
        ->and($source->roleIdsFor($tenantUser))->toBe([]);

    DB::purge('tenant');
    unlink($tenantDatabase);
    config()->set('access.group_member_model', null);
})->group('engines');

it('gives group roles only to exactly the member model class on the default connection', function (): void {
    config()->set('auth.providers.users.model', SpatieUser::class);

    $connection = app('db')->connection();
    $connection->table('user_groups')->insert(['id' => 1, 'public_id' => '11111111-1111-7111-8111-111111111111', 'name' => 'instance-admins', 'organisation_id' => null, 'is_instance' => true, 'deleted_at' => null]);
    $connection->table('user_group_user')->insert(['user_id' => 1, 'user_group_id' => 1, 'expires_at' => null]);
    $connection->table('user_group_role')->insert(['user_group_id' => 1, 'role_id' => 1]);
    $source = app(GroupRoleSourceContract::class);

    $member = (new SpatieUser)->forceFill(['id' => 1]);
    $sameTableSubclass = (new class extends SpatieUser {})->forceFill(['id' => 1]);
    $onDefaultByName = (new SpatieUser)->setConnection(config('database.default'))->forceFill(['id' => 1]);

    expect($source->instanceRoleIdsFor($member))->toBe([1])
        ->and($source->instanceRoleIdsFor($onDefaultByName))->toBe([1])
        // A subclass is configured as the member model itself (STI products).
        ->and($source->instanceRoleIdsFor($sameTableSubclass))->toBe([]);

    config()->set('access.group_member_model', $sameTableSubclass::class);

    expect($source->instanceRoleIdsFor($sameTableSubclass))->toBe([1])
        ->and($source->instanceRoleIdsFor($member))->toBe([]);

    // A non-Eloquent member (two database auth providers both return
    // GenericUser) has no connection to compare, so it gets nothing.
    config()->set('access.group_member_model', GenericUser::class);

    expect($source->instanceRoleIdsFor(new GenericUser(['id' => 1])))->toBe([])
        ->and($source->roleIdsFor(new GenericUser(['id' => 1])))->toBe([]);

    config()->set('access.group_member_model', null);
})->group('engines');

it('lists the roles of every live group, every organisation included', function (): void {
    $connection = app('db')->connection();
    $connection->table('user_groups')->insert([
        ['id' => 1, 'public_id' => '11111111-1111-7111-8111-111111111111', 'name' => 'a', 'organisation_id' => '22222222-2222-7222-8222-222222222222', 'is_instance' => false, 'deleted_at' => null],
        ['id' => 2, 'public_id' => '33333333-3333-7333-8333-333333333333', 'name' => 'b', 'organisation_id' => null, 'is_instance' => true, 'deleted_at' => null],
    ]);
    $connection->table('user_group_user')->insert([
        ['user_id' => 10, 'user_group_id' => 1, 'expires_at' => null],
        ['user_id' => 10, 'user_group_id' => 2, 'expires_at' => null],
    ]);
    $connection->table('user_group_role')->insert([
        ['user_group_id' => 1, 'role_id' => 4],
        ['user_group_id' => 2, 'role_id' => 1],
    ]);

    expect(app(GroupRoleSourceContract::class)->allRoleIdsFor((new SpatieUser)->forceFill(['id' => 10])))->toBe([1, 4]);
})->group('engines');

it('locks a member\'s memberships with a locking read, and reads nothing for a non-member', function (): void {
    $source = app(EloquentGroupRoleSource::class);
    DB::enableQueryLog();

    $source->lockMembershipsOf((new SpatieUser)->forceFill(['id' => 10]));
    $source->lockMembershipsOf(new GenericUser(['id' => 10]));

    $queries = DB::getQueryLog();
    DB::disableQueryLog();

    expect($queries)->toHaveCount(1)
        ->and($queries[0]['query'])->toContain('user_group_user')
        ->and($queries[0]['bindings'])->toBe([10]);

    if (DB::connection()->getDriverName() !== 'sqlite') {
        expect(strtolower($queries[0]['query']))->toContain('for update');
    }
})->group('engines');

it('locks the direct role pivots and the group memberships for the super-admin recount', function (): void {
    $spatieMigration = require dirname(__DIR__, 2).'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
    $spatieMigration->up();
    DB::enableQueryLog();

    app(EffectivePermissionResolver::class)->lockRoleAssignments((new SpatieUser)->forceFill(['id' => 10]));

    $queries = array_column(DB::getQueryLog(), 'query');
    DB::disableQueryLog();

    expect($queries)->toHaveCount(2)
        ->and($queries[0])->toContain('model_has_roles')
        ->and($queries[1])->toContain('user_group_user');

    $spatieMigration->down();
})->group('engines');

it('reads with locking reads only inside withLockingReads, keeping every row it locks', function (): void {
    $connection = app('db')->connection();
    $connection->table('user_groups')->insert([
        ['id' => 1, 'public_id' => '11111111-1111-7111-8111-111111111111', 'name' => 'first', 'organisation_id' => null, 'is_instance' => true, 'deleted_at' => null],
        ['id' => 2, 'public_id' => '22222222-2222-7222-8222-222222222222', 'name' => 'second', 'organisation_id' => null, 'is_instance' => true, 'deleted_at' => null],
    ]);
    $connection->table('user_group_user')->insert([
        ['user_id' => 10, 'user_group_id' => 1, 'expires_at' => null],
        ['user_id' => 10, 'user_group_id' => 2, 'expires_at' => null],
    ]);
    $connection->table('user_group_role')->insert([
        ['user_group_id' => 1, 'role_id' => 5],
        ['user_group_id' => 2, 'role_id' => 5],
    ]);
    $source = app(EloquentGroupRoleSource::class);
    $member = (new SpatieUser)->forceFill(['id' => 10]);

    // DISTINCT cannot carry FOR UPDATE on PostgreSQL: the locking read keeps one row per grant.
    expect($source->withLockingReads(fn (): array => $source->instanceRoleIdsFor($member)))->toBe([5, 5])
        ->and($source->instanceRoleIdsFor($member))->toBe([5]);
})->group('engines');

it('makes every query of a super-admin verdict a locking read only inside withLockingReads', function (): void {
    $spatieMigration = require dirname(__DIR__, 2).'/vendor/spatie/laravel-permission/database/migrations/create_permission_tables.php.stub';
    $spatieMigration->up();
    $connection = DB::connection();
    // SQLite compiles no lock clause; MySQL's grammar shows the one each query asks for.
    $connection->setQueryGrammar(new MySqlGrammar($connection));
    $resolver = app(EffectivePermissionResolver::class);
    $member = (new SpatieUser)->forceFill(['id' => 10]);
    $selects = static fn (Closure $read): array => array_values(array_filter(
        array_column($connection->pretend($read), 'query'),
        static fn (string $sql): bool => str_starts_with($sql, 'select'),
    ));

    try {
        $lockingSelects = $selects(fn () => $resolver->withLockingReads(fn (): bool => $resolver->isSuperAdmin($member)));
        $resolver->forget($member);
        $plainSelects = $selects(fn () => $resolver->isSuperAdmin($member));
    } finally {
        $connection->useDefaultQueryGrammar();
        $spatieMigration->down();
    }

    expect($lockingSelects)->not->toBeEmpty()
        ->and(array_filter($lockingSelects, static fn (string $sql): bool => ! str_ends_with($sql, 'for update')))->toBe([])
        ->and($plainSelects)->not->toBeEmpty()
        ->and(array_filter($plainSelects, static fn (string $sql): bool => str_contains($sql, 'for update')))->toBe([]);
})->group('engines');
