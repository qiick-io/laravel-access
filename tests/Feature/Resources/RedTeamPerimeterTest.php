<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\PerimeterActorResolverContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Data\ResourceSourceData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\GrantSubjectEnum;
use Qiick\Access\Resources\PerimeterEvaluatorService;
use Qiick\Access\Resources\PerimeterMissingException;
use Qiick\Access\Resources\ResourceRegistryService;
use Qiick\Access\Resources\WriteResourceGrantAction;
use Qiick\Access\Testing\ResourcePerimeterScanner;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureActorResolver;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureGovernance;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureModel;
use Qiick\Access\Tests\Support\SpatieUser;

pest()->group('red-team', 'engines');

const RT_ORGANISATION = 'a791c038-670c-4a46-9967-f6160aef638a';
const RT_SIBLING = 'b791c038-670c-4a46-9967-f6160aef638a';
const RT_PERSON = 'c791c038-670c-4a46-9967-f6160aef638a';
const RT_CEILING = 'd791c038-670c-4a46-9967-f6160aef638a';
const RT_PRODUCT = 'e791c038-670c-4a46-9967-f6160aef638a';

beforeEach(function (): void {
    foreach (['resource_grant_registry', 'resource_grant_terms', 'resource_grant_source_slots', 'resource_grants', 'principals', 'user_group_role', 'user_group_user',
        'user_groups', 'model_has_roles', 'roles', 'users', 'perimeter_fixtures', 'perimeter_audit_fixtures', 'perimeter_keys', 'perimeter_fields'] as $table) {
        Schema::dropIfExists($table);
    }

    config()->set('auth.providers.users.model', SpatieUser::class);
    config()->set('permission.teams', true);
    config()->set('permission.column_names.team_foreign_key', 'organisation_id');
    Schema::create('users', static function (Blueprint $table): void {
        $table->id();
        $table->string('name');
        $table->boolean('is_active')->default(true);
    });
    Schema::create('roles', static function (Blueprint $table): void {
        $table->id();
        $table->string('name');
        $table->string('guard_name');
        $table->uuid('organisation_id')->nullable();
    });
    Schema::create('model_has_roles', static function (Blueprint $table): void {
        $table->foreignId('role_id');
        $table->foreignId('model_id');
        $table->string('model_type');
        $table->uuid('organisation_id');
    });
    $migrations = dirname(__DIR__, 3).'/database/migrations';
    (require $migrations.'/groups/2026_11_22_120000_create_user_groups_tables.php')->up();
    (require $migrations.'/principals/2026_11_24_100000_create_principals_table.php')->up();
    (require $migrations.'/resources/2026_12_02_000000_create_resource_grants_tables.php')->up();

    $exactCollation = match (DB::connection()->getDriverName()) {
        'mysql' => 'utf8mb4_0900_bin',
        'mariadb' => 'utf8mb4_nopad_bin',
        default => null,
    };
    Schema::create('perimeter_fixtures', static function (Blueprint $table) use ($exactCollation): void {
        $table->id();
        $table->uuid('organisation_id');
        $table->uuid('product_id')->index();
        $table->string('area')->collation($exactCollation);
        $table->string('path');
        $table->string('visibility');
        $table->index(['organisation_id', 'id'], 'perimeter_ordered_tenant');
        $table->index(['organisation_id', 'area', 'id'], 'perimeter_area_tenant');
    });
    Schema::create('perimeter_audit_fixtures', static function (Blueprint $table): void {
        $table->id();
        $table->string('operation');
    });

    DB::table('users')->insert(['id' => 1, 'name' => 'Fixture subject']);
    DB::table('principals')->insert([
        ['id' => RT_PERSON, 'organisation_id' => RT_ORGANISATION, 'type' => 'user', 'name' => 'Fixture person', 'user_id' => 1, 'owner_principal_id' => null],
        ['id' => RT_CEILING, 'organisation_id' => RT_ORGANISATION, 'type' => 'ceiling', 'name' => 'Fixture profile', 'user_id' => null, 'owner_principal_id' => RT_PERSON],
    ]);

    foreach ([1 => ['support', 'docs/other'], 2 => ['policy', 'docs/handbook/chapter'], 3 => ['policy', 'docs/handbook-extra'], 4 => ['support', 'docs/handbook']] as $id => [$area, $path]) {
        DB::table('perimeter_fixtures')->insert(['id' => $id, 'organisation_id' => $id === 4 ? RT_SIBLING : RT_ORGANISATION,
            'product_id' => RT_PRODUCT, 'area' => $area, 'path' => $path, 'visibility' => 'internal']);
    }

    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('fixture.item', 'perimeter_fixtures', 'id', 'organisation_id', ['read', 'export'],
            bundles: ['reader@1' => ['read', 'export']], scopes: ['product' => 'product_id'], attributes: [
                'fixture.area' => new ResourceAttributeData('area', 'text', ['equals']),
                'fixture.path' => new ResourceAttributeData('path', 'text', ['prefix']),
                'fixture.visibility' => new ResourceAttributeData('visibility', 'text', ['at_most'], order: ['public', 'internal', 'restricted']),
            ], model: PerimeterFixtureModel::class, pageIndexAttribute: 'fixture.area', pageIndexName: 'perimeter_area_tenant'),
        new ResourceTypeData('fixture.added', 'perimeter_fixtures', 'id', 'organisation_id', ['read']),
    ], sources: ['fixture.import' => new ResourceSourceData], audiences: ['fixture.everyone']));
    $this->app->instance(PerimeterActorResolverContract::class, new PerimeterFixtureActorResolver(
        new PerimeterActorData(RT_PERSON, RT_ORGANISATION, 'web'),
    ));
    $this->app->instance(ResourceGrantGovernanceContract::class, new PerimeterFixtureGovernance);
    $this->app->instance(ActiveUsersContract::class, new class implements ActiveUsersContract
    {
        /** @return Builder<Model> */
        public function query(): Builder
        {
            /** @var Builder<Model> */
            return SpatieUser::query()->where('is_active', true);
        }
    });
});

afterEach(function (): void {
    foreach (['resource_grant_registry', 'resource_grant_terms', 'resource_grant_source_slots', 'resource_grants', 'principals', 'user_group_role', 'user_group_user',
        'user_groups', 'model_has_roles', 'roles', 'users', 'perimeter_fixtures', 'perimeter_audit_fixtures', 'perimeter_keys', 'perimeter_fields'] as $table) {
        if ($table === 'principals' && Schema::hasTable($table)) {
            DB::table($table)->update(['owner_principal_id' => null]);
        }

        Schema::dropIfExists($table);
    }
});

const RT_AGENT = 'f791c038-670c-4a46-9967-f6160aef638a';

function rtRequest(string $action = 'read'): PerimeterRequestData
{
    return new PerimeterRequestData('fixture.item', $action, RT_ORGANISATION, new ResourceScopeData('boundary'));
}

/** @param array<string, mixed> $constraints */
function rtGrant(array $constraints = [], GrantSubjectEnum $kind = GrantSubjectEnum::Principal, int|string $subject = RT_PERSON): ?string
{
    return app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        $kind, $subject, RT_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow, $constraints,
    ), isProvisioning: true);
}

/** Doubles the four seeded rows inside the database up to 2^20 rows. */
function rtGrowFixture(int $rows = 1048576): void
{
    for ($size = 4; $size < $rows; $size *= 2) {
        DB::table('perimeter_fixtures')->insertUsing(
            ['id', 'organisation_id', 'product_id', 'area', 'path', 'visibility'],
            DB::table('perimeter_fixtures')->selectRaw('id + ? as id, organisation_id, product_id, area, path, visibility', [$size]),
        );
    }

    DB::connection()->statement(match (DB::connection()->getDriverName()) {
        'mysql', 'mariadb' => 'ANALYZE TABLE perimeter_fixtures, resource_grants, resource_grant_terms',
        default => 'ANALYZE',
    });
}

it('RT1 keeps the human owner lane of an agent when the owner is authorized through an audience', function (): void {
    DB::table('principals')->insert(['id' => RT_AGENT, 'organisation_id' => RT_ORGANISATION, 'type' => 'agent', 'name' => 'Agent',
        'user_id' => null, 'owner_principal_id' => RT_PERSON]);
    rtGrant(kind: GrantSubjectEnum::Audience, subject: 'fixture.everyone');
    rtGrant(subject: RT_AGENT);
    $actors = app(PerimeterActorResolverContract::class);
    $actors->actor = new PerimeterActorData(RT_PERSON, RT_ORGANISATION, 'web', audiences: ['fixture.everyone']);
    expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeTrue();
    $actors->actor = new PerimeterActorData(RT_PERSON, RT_ORGANISATION, 'web', isDelegated: true, audiences: ['fixture.everyone']);
    expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeTrue();
    // The same human, acting through an owned agent with its own grant.
    $actors->actor = new PerimeterActorData(RT_AGENT, RT_ORGANISATION, 'web', ownerAudiences: ['fixture.everyone']);
    expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeTrue();
});

it('RT2 refuses incrementEach and decrementEach writes through a read perimeter', function (): void {
    Schema::table('perimeter_fixtures', static function (Blueprint $table): void {
        $table->integer('hits')->default(0);
        $table->dateTime('updated_at')->nullable();
    });
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $query = PerimeterFixtureModel::query()->forPerimeter(rtRequest());
    expect(fn () => $query->incrementEach(['hits' => 5]))->toThrow(PerimeterMissingException::class)
        ->and(fn () => $query->decrementEach(['hits' => 5]))->toThrow(PerimeterMissingException::class)
        ->and(fn () => $query->touch())->toThrow(PerimeterMissingException::class)
        ->and(DB::table('perimeter_fixtures')->where('id', 1)->value('hits'))->toBe(0);
});

it('RT3 does not turn a perimeter read inside a transaction into a write on the global super-admin lock', function (): void {
    rtGrant();
    $before = DB::table('access_locks')->where('name', 'super_admin')->value('version');
    DB::transaction(static fn () => app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1));
    app(PerimeterEvaluatorService::class)->orderedKeys(rtRequest(), null, 10);
    expect(DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($before);
});

it('rejects authorization reads on an uncommitted transaction isolation setting', function (): void {
    rtGrant();
    DB::statement('PRAGMA read_uncommitted = 1');

    try {
        expect(fn () => DB::transaction(static fn () => app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1)))
            ->toThrow(LogicException::class, 'could read uncommitted changes');
    } finally {
        DB::statement('PRAGMA read_uncommitted = 0');
    }
})->skip(fn () => DB::connection()->getDriverName() !== 'sqlite', 'SQLite isolation flag only');

it('RT4 does not fail a repeatable-read reader because another reader paginated concurrently', function (): void {
    $driver = DB::connection()->getDriverName();
    rtGrant();
    $connectionName = DB::getDefaultConnection();
    config()->set('database.connections.rt_other', config('database.connections.'.$connectionName));
    $reader = DB::connection($connectionName);
    $reader->beginTransaction();

    try {
        if ($driver === 'pgsql') {
            $reader->statement('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        }

        $reader->table('users')->count();
        $lockBefore = $reader->table('access_locks')->where('name', 'super_admin')->value('version');
        DB::setDefaultConnection('rt_other');
        expect(app(PerimeterEvaluatorService::class)->orderedKeys(rtRequest(), null, 2))->toBe([1, 2])
            ->and(DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($lockBefore);
        DB::setDefaultConnection($connectionName);
        expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeTrue();
    } finally {
        DB::setDefaultConnection($connectionName);
        $reader->rollBack();
        DB::purge('rt_other');
    }
})->skip(fn () => DB::connection()->getDriverName() === 'sqlite', 'server engines only');

it('denies a repeatable-read snapshot after a grant was revoked on the primary', function (): void {
    $grant = rtGrant();
    $connectionName = DB::getDefaultConnection();
    config()->set('database.connections.rt_other', config('database.connections.'.$connectionName));
    $reader = DB::connection($connectionName);
    $reader->beginTransaction();

    try {
        if ($reader->getDriverName() === 'pgsql') {
            $reader->statement('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        }

        expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeTrue();
        DB::setDefaultConnection('rt_other');
        expect(app(WriteResourceGrantAction::class)->revoke($grant, RT_ORGANISATION, 'revoked'))->toBeTrue();
        DB::setDefaultConnection($connectionName);
        expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeFalse();
    } finally {
        DB::setDefaultConnection($connectionName);
        $reader->rollBack();
        DB::purge('rt_other');
    }
})->skip(fn () => DB::connection()->getDriverName() === 'sqlite', 'server engines only');

it('keeps WAL snapshot reads nonlocking and detects a committed authorization change', function (): void {
    $grant = rtGrant();
    $previous = DB::getDefaultConnection();
    $file = tempnam(sys_get_temp_dir(), 'resource-snapshot-');
    DB::statement('VACUUM INTO '.DB::connection()->getPdo()->quote($file));
    $configuration = ['driver' => 'sqlite', 'database' => $file, 'prefix' => '', 'foreign_key_constraints' => true, 'journal_mode' => 'WAL'];
    config()->set('database.connections.rt_snapshot', $configuration);
    config()->set('database.connections.rt_writer', $configuration);
    $reader = DB::connection('rt_snapshot');
    $reader->beginTransaction();

    try {
        DB::setDefaultConnection('rt_snapshot');
        expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeTrue();
        $before = $reader->table('access_locks')->where('name', 'super_admin')->value('version');
        DB::setDefaultConnection('rt_writer');
        expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeTrue()
            ->and(DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($before);
        expect(app(WriteResourceGrantAction::class)->revoke($grant, RT_ORGANISATION, 'revoked'))->toBeTrue();
        DB::setDefaultConnection('rt_snapshot');
        expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeFalse();
    } finally {
        DB::setDefaultConnection($previous);
        $reader->rollBack();
        DB::purge('rt_snapshot');
        DB::purge('rt_writer');

        foreach ([$file, $file.'-wal', $file.'-shm'] as $fixture) {
            if (is_file($fixture)) {
                unlink($fixture);
            }
        }
    }
})->skip(fn () => DB::connection()->getDriverName() !== 'sqlite', 'SQLite WAL only');

it('RT5 fails the whole evaluation closed on an eligible reserved deny outside the requested rows', function (): void {
    rtGrant();
    $deny = rtGrant();
    DB::table('resource_grants')->where('public_id', $deny)->update(['effect' => 'deny', 'scope_kind' => 'product', 'scope_public_id' => RT_SIBLING]);
    expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toBeFalse();
});

it('RT6 stays within budget with one thousand distinct live grants on one million rows', function (): void {
    rtGrowFixture();
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);

    for ($number = 0; $number < 1000; $number++) {
        // Distinct complete predicates: the digest grouping cannot fold them.
        rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/section-'.$number]]);
    }
    $evaluator = app(PerimeterEvaluatorService::class);
    $samples = [];

    for ($iteration = 0; $iteration < 6; $iteration++) {
        $start = hrtime(true);
        expect($evaluator->allows(rtRequest(), 1))->toBeTrue();
        $selected = hrtime(true);
        expect($evaluator->orderedKeys(rtRequest(), null, 50))->toHaveCount(50);
        $samples[] = [($selected - $start) / 1e9, (hrtime(true) - $selected) / 1e9];
    }
    fwrite(STDERR, 'RT6 '.DB::connection()->getDriverName().' '.json_encode($samples).PHP_EOL);
    expect(max(array_column(array_slice($samples, 1), 0)))->toBeLessThan(1.0)
        ->and(max(array_column(array_slice($samples, 1), 1)))->toBeLessThan(1.0);
})->group('red-team-scale', 'resource-scale');

it('RT7 pages a sparse authorized set without sweeping the candidate table window by window', function (): void {
    rtGrowFixture();
    $last = (int) DB::table('perimeter_fixtures')->max('id');
    DB::table('perimeter_fixtures')->where('id', '>', $last - 60)->update(['area' => 'rare']);
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['rare']]]);
    $queries = 0;
    DB::listen(static function () use (&$queries): void {
        $queries++;
    });
    $start = hrtime(true);
    $page = app(PerimeterEvaluatorService::class)->orderedKeys(rtRequest(), null, 50);
    $seconds = (hrtime(true) - $start) / 1e9;
    fwrite(STDERR, 'RT7 '.DB::connection()->getDriverName()." {$seconds}s {$queries} queries".PHP_EOL);
    expect($page)->toHaveCount(45)->and($seconds)->toBeLessThan(1.0)->and($queries)->toBeLessThan(50);
})->group('red-team-scale', 'resource-scale');

it('returns stable keyset pages through indexed and ordinary grant branches', function (): void {
    $perimeter = app(PerimeterEvaluatorService::class);
    expect($perimeter->orderedKeys(rtRequest(), null, 2))->toBe([]);
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $page = $perimeter->orderedKeys(rtRequest(), null, 1);
    expect($page)->toBe([1])->and($perimeter->orderedKeys(rtRequest(), $page[0], 2))->toBe([]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/handbook']]);
    expect($perimeter->orderedKeys(rtRequest(), null, 1))->toBe([1])
        ->and($perimeter->orderedKeys(rtRequest(), 1, 2))->toBe([2]);
    app(PerimeterActorResolverContract::class)->actor = null;
    expect($perimeter->orderedKeys(rtRequest(), null, 2))->toBe([]);
});

it('sends portable page projections and index instructions to each MySQL-family driver', function (string $driver): void {
    // Record the public query sent to the SQL driver without needing a server
    // in the SQLite mutation job. Engine tests execute the same statements.
    $connectionName = DB::getDefaultConnection();
    $connection = new class(DB::connection()->getPdo(), 'fixture', '', ['driver' => $driver]) extends MySqlConnection
    {
        public array $statements = [];

        public function select($query, $bindings = [], $useReadPdo = true, array $fetchUsing = []): array
        {
            $this->statements[] = [$query, $useReadPdo];

            if (str_starts_with($query, 'select * from `principals`')) {
                return [(object) ['id' => RT_PERSON, 'type' => 'user', 'owner_principal_id' => null, 'user_id' => 1, 'expires_at' => null]];
            }

            return [(object) ['record_key' => 1]];
        }
    };
    config()->set('database.connections.rt_plan', ['driver' => 'rt_plan']);
    DB::extend('rt_plan', static fn () => $connection);
    DB::setDefaultConnection('rt_plan');

    try {
        expect(app(PerimeterEvaluatorService::class)->orderedKeys(rtRequest(), null, 1))->toBe([1]);
        expect($connection->statements)->toHaveCount(2);
        [$sql, $usesReadPdo] = $connection->statements[1];
        expect($usesReadPdo)->toBeFalse()
            ->and(substr_count($sql, 'STRAIGHT_JOIN'))->toBe(1)
            ->and($sql)->toContain('`perimeter_fixtures` as `access_candidate` FORCE INDEX (`perimeter_area_tenant`)')
            ->and(substr_count($sql, '`access_candidate`.`id` as record_key'))->toBe($driver === 'mysql' ? 2 : 1)
            ->and(str_contains($sql, 'SET_VAR(optimizer_switch'))->toBe($driver === 'mysql');
    } finally {
        DB::setDefaultConnection($connectionName);
        DB::purge('rt_plan');
        DB::forgetExtension('rt_plan');
    }
})->with(['mysql', 'mariadb']);

it('RT8 flags protected-table SQL in aliased joins, interpolated strings and heredocs', function (): void {
    $scanner = new ResourcePerimeterScanner;
    $sources = [
        "<?php Item::query()->forPerimeter(\$r)->join('perimeter_fixtures as leak', 'leak.organisation_id', '=', 'perimeter_fixtures.organisation_id')->get(['leak.*']);",
        "<?php DB::select(\"select * from perimeter_fixtures where organisation_id = '{\$tenant}'\");",
        "<?php DB::select(<<<SQL\nselect path from perimeter_fixtures\nSQL);",
    ];

    foreach ($sources as $source) {
        expect($scanner->inspect($source, ['perimeter_fixtures']))->not->toBe([]);
    }
});

it('RT9 rejects an implicit unrestricted any-of branch instead of widening the grant', function (): void {
    try {
        rtGrant(['access.any-of' => [[], ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]]]);
    } catch (InvalidArgumentException) {
    }
    expect(app(PerimeterEvaluatorService::class)->allows(rtRequest(), 2))->toBeFalse();
});

it('RT10 requires separate authorization before composing joined Eloquent resources', function (): void {
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    expect(fn () => PerimeterFixtureModel::query()->forPerimeter(rtRequest())
        ->join('perimeter_fixtures as related', 'related.organisation_id', '=', 'perimeter_fixtures.organisation_id')->get())
        ->toThrow(PerimeterMissingException::class, 'separately authorized perimeter relations');
    expect(fn () => PerimeterFixtureModel::query()->forPerimeter(rtRequest())->fromSub(DB::table('perimeter_fixtures'), 'derived')->get())
        ->toThrow(PerimeterMissingException::class, 'separately authorized perimeter relations');
    expect(fn () => PerimeterFixtureModel::query()->forPerimeter(rtRequest())->union(DB::table('perimeter_fixtures'))->get())
        ->toThrow(PerimeterMissingException::class, 'separately authorized perimeter relations');
    expect(fn () => PerimeterFixtureModel::query()->fromQuery('select 1'))->toThrow(PerimeterMissingException::class);
});
