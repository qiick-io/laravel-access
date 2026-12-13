<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\Connectors\ConnectionFactory;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\PostgresConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\PerimeterActorResolverContract;
use Qiick\Access\Contracts\ResourceConstraintCompilerContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Data\ResourceRelationData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Data\ResourceSourceData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\GrantSubjectEnum;
use Qiick\Access\Principals\EloquentPrincipalDirectory;
use Qiick\Access\Resources\PerimeterEvaluatorService;
use Qiick\Access\Resources\PerimeterMissingException;
use Qiick\Access\Resources\PerimeterSubjectsService;
use Qiick\Access\Resources\ResourceEpochService;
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
    foreach (['resource_grant_registry', 'resource_grant_epochs', 'resource_grant_terms', 'resource_grant_source_slots', 'resource_grants', 'principals', 'user_group_role', 'user_group_user',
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
        'pgsql' => 'C',
        default => null,
    };
    Schema::create('perimeter_fixtures', static function (Blueprint $table) use ($exactCollation): void {
        $table->id();
        $table->uuid('organisation_id');
        $table->uuid('product_id')->index();
        $table->string('area')->collation($exactCollation);
        $table->string('path')->collation($exactCollation);
        $table->string('visibility')->collation($exactCollation);
        $table->index(['organisation_id', 'id'], 'perimeter_ordered_tenant');
        $table->index(['organisation_id', 'area', 'id'], 'perimeter_area_tenant');
        $table->index(['organisation_id', 'path', 'id'], 'perimeter_path_tenant');
        $table->index(['organisation_id', 'visibility', 'id'], 'perimeter_visibility_tenant');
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
                'fixture.visibility' => new ResourceAttributeData('visibility', 'text', ['at_most', 'at_least'],
                    order: ['public', 'internal', 'restricted'], pageIndexName: 'perimeter_visibility_tenant'),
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
    Schema::dropIfExists('perimeter_prefixes');

    foreach (['resource_grant_registry', 'resource_grant_epochs', 'resource_grant_terms', 'resource_grant_source_slots', 'resource_grants', 'principals', 'user_group_role', 'user_group_user',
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

/** Retain the actual probe so a test can disconnect that session only. */
function rtCaptureFreshnessProbe(?Connection &$primary): void
{
    $connectionFactory = app(ConnectionFactory::class);
    $factory = Mockery::mock(ConnectionFactory::class);
    $factory->shouldReceive('make')->twice()->andReturnUsing(static function ($configuration, $name) use ($connectionFactory, &$primary) {
        $fresh = $connectionFactory->make($configuration, $name);
        $primary ??= $fresh;

        return $fresh;
    });
    app()->instance(ResourceEpochService::class, new ResourceEpochService($factory));
}

/** Record the paginated statement and its positional operands on every engine. */
function rtCapturePageSql(?string &$pageSql, array &$pageBindings): void
{
    DB::listen(static function ($statement) use (&$pageSql, &$pageBindings): void {
        if (str_contains($statement->sql, 'record_key') && str_contains($statement->sql, 'access_candidate')) {
            $pageSql = str_replace(['"', '`'], '', $statement->sql);
            $pageBindings = $statement->bindings;
        }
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

it('requires a retry for a repeatable-read snapshot after a grant was revoked on the primary', function (): void {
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
        expect(fn () => app(PerimeterEvaluatorService::class)->allows(rtRequest(), 1))->toThrow(PDOException::class, 'SQLSTATE[40001]');
    } finally {
        DB::setDefaultConnection($connectionName);
        $reader->rollBack();
        DB::purge('rt_other');
    }
})->skip(fn () => DB::connection()->getDriverName() === 'sqlite', 'server engines only');

it('keeps WAL snapshot reads nonlocking and detects a committed authorization change', function (): void {
    $grant = rtGrant();
    DB::table('principals')->insert(['id' => RT_AGENT, 'organisation_id' => RT_ORGANISATION,
        'name' => 'Agent', 'type' => 'agent', 'owner_principal_id' => RT_PERSON]);
    rtGrant(subject: RT_AGENT);
    $ceiling = rtGrant(subject: RT_CEILING);
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(
        RT_AGENT, RT_ORGANISATION, 'web', RT_CEILING, true, true, audiences: ['fixture.everyone'],
        ownerAudiences: ['fixture.everyone'],
    );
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
        $primary = null;
        rtCaptureFreshnessProbe($primary);
        $evaluator = app(PerimeterEvaluatorService::class);
        expect($evaluator->allows(rtRequest(), 1))->toBeTrue();
        $primary->disconnect();
        expect($evaluator->allows(rtRequest(), 1))->toBeTrue()->and($reader->transactionLevel())->toBe(1);
        $before = $reader->table('access_locks')->where('name', 'super_admin')->value('version');
        DB::setDefaultConnection('rt_writer');
        expect($evaluator->allows(rtRequest(), 1))->toBeTrue()
            ->and(DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($before);
        rt2Grant([], RT_SIBLING);
        DB::setDefaultConnection('rt_snapshot');
        expect($evaluator->orderedKeys(rtRequest(), null, 2))->toBe([1, 2]);
        DB::setDefaultConnection('rt_writer');
        expect(app(WriteResourceGrantAction::class)->revoke($grant, RT_ORGANISATION, 'revoked'))->toBeTrue();
        DB::setDefaultConnection('rt_snapshot');
        expect(fn () => $evaluator->allows(rtRequest(), 1))->toThrow(static function (PDOException $failure): void {
            expect($failure->getCode())->toBe(40001)->and($failure->getMessage())->toContain('SQLSTATE[40001]');
        })
            ->and(fn () => $evaluator->orderedKeys(rtRequest(), null, 2))->toThrow(PDOException::class, 'SQLSTATE[40001]');
        $reader->rollBack();

        DB::setDefaultConnection('rt_writer');
        rtGrant();
        DB::setDefaultConnection('rt_snapshot');
        $reader->beginTransaction();
        expect($evaluator->allows(rtRequest(), 1))->toBeTrue();
        DB::setDefaultConnection('rt_writer');
        expect(app(WriteResourceGrantAction::class)->revoke($ceiling, RT_ORGANISATION, 'revoked'))->toBeTrue();
        DB::setDefaultConnection('rt_snapshot');
        expect(fn () => $evaluator->allows(rtRequest(), 1))->toThrow(PDOException::class, 'SQLSTATE[40001]');
        $reader->rollBack();

        $reader->beginTransaction();
        expect($evaluator->allows(rtRequest(), 1))->toBeFalse();
        DB::setDefaultConnection('rt_writer');
        rt2Grant([], RT_ORGANISATION);
        DB::setDefaultConnection('rt_snapshot');
        expect(fn () => $evaluator->allows(rtRequest(), 1))->toThrow(PDOException::class, 'SQLSTATE[40001]');
        $reader->rollBack();

        $reader->beginTransaction();
        rtGrant(subject: RT_CEILING);
        expect($evaluator->allows(rtRequest(), 1))->toBeTrue();
        $reader->commit();

        $writer = DB::connection('rt_writer');
        $writer->table('user_groups')->insert(['id' => 17, 'name' => 'Instance', 'public_id' => RT_SIBLING, 'is_instance' => true]);
        $writer->table('user_group_user')->insert(['user_id' => 1, 'user_group_id' => 17]);
        ResourceEpochService::advance($writer, RT_ORGANISATION, 'group', 17);
        ResourceEpochService::advance($writer, RT_ORGANISATION, 'group', 17);

        foreach (['group' => 17, 'instance-member' => 1] as $kind => $identity) {
            $reader->beginTransaction();
            expect($evaluator->allows(rtRequest(), 1))->toBeTrue();
            ResourceEpochService::advance($writer, null, 'instance-member', 999);
            ResourceEpochService::advance($writer, RT_SIBLING, $kind, $identity);
            expect($evaluator->allows(rtRequest(), 1))->toBeTrue();
            ResourceEpochService::advance($writer, null, $kind, $identity);
            expect(fn () => $evaluator->allows(rtRequest(), 1))->toThrow(PDOException::class, 'SQLSTATE[40001]');
            $reader->rollBack();
        }

        $agent = $writer->table('principals')->where('id', RT_AGENT);
        $agent->update(['deactivated_at' => now('UTC')]);
        $reader->beginTransaction();
        expect($evaluator->allows(rtRequest(), 1))->toBeFalse();
        $agent->update(['deactivated_at' => null]);
        ResourceEpochService::advance($writer, RT_ORGANISATION, 'principal', RT_AGENT);
        expect(fn () => $evaluator->allows(rtRequest(), 1))->toThrow(PDOException::class, 'SQLSTATE[40001]');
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
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->allows(rtRequest(), 1))->toBeFalse()->and($evaluator->orderedKeys(rtRequest(), null, 2))->toBe([]);
});

it('keeps pages inside the verified credential profile and rejects an eligible reserved deny', function (): void {
    rtGrant();
    $profile = rtGrant(subject: RT_CEILING);
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(RT_PERSON, RT_ORGANISATION, 'web', RT_CEILING, true, true);
    $evaluator = app(PerimeterEvaluatorService::class);
    $page = static fn (): array => $evaluator->orderedKeys(rtRequest(), null, 2);
    expect($page())->toBe([1, 2]);

    $principal = DB::table('principals')->where('id', RT_CEILING);
    $principal->update(['deactivated_at' => now('UTC')]);
    expect($page())->toBe([]);
    $principal->update(['deactivated_at' => null]);

    $grant = DB::table('resource_grants')->where('public_id', $profile);
    $grant->update(['source' => 'unregistered', 'source_public_id' => RT_SIBLING, 'source_slot' => 1, 'source_revision' => 1]);
    expect($page())->toBe([]);
    $grant->update(['source' => 'manual', 'source_public_id' => null, 'source_slot' => null, 'source_revision' => null,
        'scope_kind' => 'product', 'scope_public_id' => RT_SIBLING]);
    expect($page())->toBe([]);
    $grant->update(['scope_kind' => 'boundary', 'scope_public_id' => null]);
    expect($page())->toBe([1, 2]);

    $deny = rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]], subject: RT_CEILING);
    DB::table('resource_grants')->where('public_id', $deny)->update(['effect' => 'deny']);
    expect($page())->toBe([]);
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
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support', 'policy']]]);
    expect($perimeter->orderedKeys(rtRequest(), 1, 2))->toBe([2, 3])
        ->and($perimeter->orderedKeys(rtRequest(), 3, 2))->toBe([]);
    app(PerimeterActorResolverContract::class)->actor = null;
    expect($perimeter->orderedKeys(rtRequest(), null, 2))->toBe([]);
});

it('sends portable page projections and index instructions to each MySQL-family server', function (string $server, bool $hasPrefixIndex, ?string $driver = null): void {
    if ($hasPrefixIndex) {
        rtRegisterPrefixPageIndex();
    }

    // Record the public query sent to the SQL driver without needing a server
    // in the SQLite mutation job. Engine tests execute the same statements.
    $connectionName = DB::getDefaultConnection();
    $connection = new class(DB::connection()->getPdo(), 'fixture', '', ['driver' => $driver ?? $server, 'server' => $server]) extends MySqlConnection
    {
        public array $statements = [];

        public function isMaria(): bool
        {
            return $this->getConfig('server') === 'mariadb';
        }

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
            ->and($sql)->toContain('`perimeter_fixtures` as `access_candidate` FORCE INDEX (`perimeter_area_tenant`)')
            ->and($sql)->toContain('FORCE INDEX (`perimeter_visibility_tenant`)')
            ->and(substr_count($sql, 'STRAIGHT_JOIN'))->toBe($hasPrefixIndex || $server === 'mariadb' ? 4 : 3)
            ->and(substr_count($sql, '`access_candidate`.`id` as record_key'))->toBe($server === 'mysql' ? 6 : 4)
            ->and($sql)->toContain('`access_multiple_values` limit 1 offset 1')
            ->and(preg_match('/`access_candidate`\.`area` = \(select distinct .*? limit 1\) and not exists/', $sql))->toBe(1)
            ->and(str_contains($sql, 'SET_VAR(optimizer_switch'))->toBe($server === 'mysql')
            ->and($sql)->toContain($server === 'mariadb' ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin');
        expect(str_contains($sql, 'force index (perimeter_area_tenant)'))->toBe($server === 'mariadb');

        if ($hasPrefixIndex) {
            expect($sql)->toContain('FORCE INDEX (`perimeter_prefix_tenant`)');
        } else {
            expect($sql)->toContain('`access_candidate`.`path` >= ((select min(')
                ->and($sql)->toContain('`access_candidate`.`path` < ((select max(concat(');
            expect(str_contains($sql, '`access_path_range`'))->toBe($server === 'mariadb');

            if ($server === 'mariadb') {
                expect($sql)->toContain('select distinct `access_candidate`.`id` as `record_key` from `perimeter_fixtures` as `access_candidate`')
                    ->and($sql)->toContain('`access_candidate`.`organisation_id` = ?) as `access_path_range` inner join `perimeter_fixtures` as `access_candidate` on `access_candidate`.`id` = `access_path_range`.`record_key`')
                    ->and($sql)->toContain('select collation(`access_candidate`.`path`) from `perimeter_fixtures` as `access_candidate`')
                    ->and(substr_count($sql, '`access_candidate`.`path` is not null and `access_candidate`.`organisation_id` = ?'))->toBe(3)
                    ->and(substr_count($sql, 'order by `access_candidate`.`path` asc limit 1'))->toBe(2)
                    ->and(substr_count($sql, 'order by `access_candidate`.`path` desc limit 1'))->toBe(1);
            }
        }
    } finally {
        DB::setDefaultConnection($connectionName);
        DB::purge('rt_plan');
        DB::forgetExtension('rt_plan');
    }
})->with([['mysql', false], ['mariadb', false], ['mysql', true], ['mariadb', true], ['mariadb', false, 'mysql']]);

it('keeps the PostgreSQL limit within each equality and ordinal index lookup', function (): void {
    $connectionName = DB::getDefaultConnection();
    $connection = new class(DB::connection()->getPdo(), 'fixture', '', ['driver' => 'pgsql']) extends PostgresConnection
    {
        public string $pageSql;

        public function select($query, $bindings = [], $useReadPdo = true, array $fetchUsing = []): array
        {
            if (str_starts_with($query, 'select * from "principals"')) {
                return [(object) ['id' => RT_PERSON, 'type' => 'user', 'owner_principal_id' => null, 'user_id' => 1, 'expires_at' => null]];
            }

            $this->pageSql = $query;

            return [(object) ['record_key' => 1]];
        }
    };
    config()->set('database.connections.rt_plan', ['driver' => 'rt_plan']);
    DB::extend('rt_plan', static fn () => $connection);
    DB::setDefaultConnection('rt_plan');

    try {
        $evaluator = app(PerimeterEvaluatorService::class);
        $unrestrictedProof = 'case when "access_grant"."term_count" = 1 and exists';
        expect($evaluator->constraintFor(rtRequest())->query()->toSql())->toContain($unrestrictedProof)
            ->and($evaluator->orderedKeys(rtRequest(), 0, 2))->toBe([1]);
        expect(substr_count($connection->pageSql, 'inner join lateral'))->toBe(7)
            ->and($connection->pageSql)->not->toContain($unrestrictedProof)
            ->and($connection->pageSql)->toContain('"access_candidate"."area" >= "access_page_values"."operand" and "access_candidate"."area" <= "access_page_values"."operand"')
            ->and($connection->pageSql)->toContain('select distinct "access_value_page"."record_key" from')
            ->and($connection->pageSql)->toContain('"access_candidate"."organisation_id" = ? and "access_candidate"."id" > ? order by "access_candidate"."area" asc, "access_candidate"."id" asc offset 0) as "access_lookup"')
            ->and($connection->pageSql)->toContain('"access_candidate"."id" > ? order by "record_key" asc) as "access_lookup" inner join lateral')
            ->and($connection->pageSql)->toContain('"access_candidate"."id" = "access_lookup"."record_key" limit 1) as "access_proof"')
            ->and($connection->pageSql)->toContain('order by "access_lookup"."operand" asc, "access_lookup"."record_key" asc limit 2) as "access_value_page"');
    } finally {
        DB::setDefaultConnection($connectionName);
        DB::purge('rt_plan');
        DB::forgetExtension('rt_plan');
    }
});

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

/** @param array<string, mixed> $constraints */
function rt2Grant(array $constraints, string $organisation): void
{
    app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Audience, 'fixture.everyone', $organisation, 'fixture.item', new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow, $constraints,
    ), isProvisioning: true);
}

/**
 * Keep the query ceiling in every run and allow for shared-runner timing variance.
 * Run ACCESS_STRICT_RESOURCE_TIMING=1 vendor/bin/pest --group=resource-scale
 * to enforce each case's tighter budget on a dedicated runner.
 */
function rt2Page(string $label, int $expected, float $budget = 1.0): void
{
    $budget = getenv('ACCESS_STRICT_RESOURCE_TIMING') === '1' ? $budget : 1.0;
    $queries = 0;
    DB::listen(static function () use (&$queries): void {
        $queries++;
    });
    $samples = [];

    for ($iteration = 0; $iteration < 3; $iteration++) {
        $start = hrtime(true);
        $page = app(PerimeterEvaluatorService::class)->orderedKeys(rtRequest(), null, 50);
        $samples[] = round((hrtime(true) - $start) / 1e9, 3);
        expect($page)->toHaveCount($expected);
    }
    fwrite(STDERR, "{$label} ".DB::connection()->getDriverName().' '.json_encode($samples)." {$queries} queries".PHP_EOL);
    expect(max($samples))->toBeLessThan($budget)->and($queries)->toBeLessThanOrEqual(6);
}

function rtRegisterPrefixPageIndex(bool $hasEqualityIndex = true, array $additionalAttributes = []): void
{
    $driver = DB::connection()->getDriverName();
    $collation = match ($driver) {
        'mysql' => 'utf8mb4_0900_bin',
        'mariadb' => 'utf8mb4_nopad_bin',
        'pgsql' => 'C',
        default => null,
    };
    Schema::create('perimeter_prefixes', static function (Blueprint $table) use ($collation): void {
        $table->uuid('organisation_id');
        $table->unsignedBigInteger('record_id');
        $table->string('prefix')->collation($collation);
        $table->unique(['organisation_id', 'prefix', 'record_id'], 'perimeter_prefix_tenant');
    });

    $records = DB::table('perimeter_fixtures');
    $prefixes = DB::table('perimeter_prefixes');
    $columns = ['organisation_id', 'record_id', 'prefix'];
    $prefixes->insertUsing($columns, (clone $records)->selectRaw('organisation_id, id, path'));
    $first = match ($driver) {
        'pgsql' => "split_part(path, '/', 1)",
        'sqlite' => "substr(path, 1, instr(path, '/') - 1)",
        default => "substring_index(path, '/', 1)",
    };
    $second = match ($driver) {
        'pgsql' => "split_part(path, '/', 1) || '/' || split_part(path, '/', 2)",
        'sqlite' => "substr(path, 1, instr(path, '/') + instr(substr(path, instr(path, '/') + 1), '/') - 1)",
        default => "substring_index(path, '/', 2)",
    };
    $prefixes->insertUsing($columns, (clone $records)->where('path', 'like', '%/%')->selectRaw("organisation_id, id, {$first}"));
    $prefixes->insertUsing($columns, $records->where('path', 'like', '%/%/%')->selectRaw("organisation_id, id, {$second}"));

    $previous = app(ResourceRegistryService::class);
    $resource = $previous->find('fixture.item');
    app()->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('fixture.item', 'perimeter_fixtures', 'id', 'organisation_id', $resource->actions,
            bundles: $resource->bundles, scopes: $resource->scopes, attributes: [...$resource->attributes, ...$additionalAttributes],
            model: $resource->model, pageIndexAttribute: $hasEqualityIndex ? 'fixture.area' : null,
            pageIndexName: $hasEqualityIndex ? 'perimeter_area_tenant' : null,
            pagePrefixAttribute: 'fixture.path', pagePrefixRelation: new ResourceRelationData('perimeter_prefixes', 'record_id', 'prefix', 'organisation_id'),
            pagePrefixIndexName: 'perimeter_prefix_tenant'),
    ], sources: $previous->sources, audiences: $previous->audiences));
}

it('RT11 pages a sparse set authorized by an unanchored prefix grant', function (): void {
    rtGrowFixture();
    $last = (int) DB::table('perimeter_fixtures')->max('id');
    DB::table('perimeter_fixtures')->where('id', '>', $last - 60)->update(['path' => 'docs/rare/x']);
    rtRegisterPrefixPageIndex(hasEqualityIndex: false);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/rare']]);
    rt2Page('RT11', 45);
})->group('red-team-2-scale', 'resource-scale');

it('RT12 keeps the indexed sparse page when the actor also holds an unrelated unanchored grant', function (): void {
    rtGrowFixture();
    $last = (int) DB::table('perimeter_fixtures')->max('id');
    DB::table('perimeter_fixtures')->where('id', '>', $last - 60)->update(['area' => 'rare']);
    rtRegisterPrefixPageIndex();
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['rare']]]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/nothing-matches']]);
    rt2Page('RT12', 45);
})->group('red-team-2-scale', 'resource-scale');

it('merges prefix and equality candidates without duplicate records or sibling and near-prefix rows', function (): void {
    rtRegisterPrefixPageIndex();
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/handbook']]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/other']]);
    $pageSql = null;
    DB::listen(static function ($statement) use (&$pageSql): void {
        if (str_contains($statement->sql, 'access_page_prefixes')) {
            $pageSql = $statement->sql;
        }
    });
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->orderedKeys(rtRequest(), null, 2))->toBe([1, 2])
        ->and($evaluator->orderedKeys(rtRequest(), 1, 2))->toBe([2])
        ->and(preg_match_all('/not exists \(select \* from [\x60"]resource_grant_terms[\x60"] as [\x60"]access_anchor[\x60"]/', $pageSql ?? ''))->toBe(4);
});

it('uses a prefix-only index and refuses candidate witnesses from another tenant', function (): void {
    rtRegisterPrefixPageIndex(hasEqualityIndex: false, additionalAttributes: [
        'fixture.visibility' => new ResourceAttributeData('visibility', 'text', ['at_most'], order: ['public', 'internal', 'restricted']),
    ]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/other']]);
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->orderedKeys(rtRequest(), null, 2))->toBe([1]);
    DB::table('perimeter_prefixes')->where('record_id', 1)->update(['organisation_id' => RT_SIBLING]);
    expect($evaluator->allows(rtRequest(), 1))->toBeTrue()
        ->and($evaluator->orderedKeys(rtRequest(), null, 2))->toBe([]);
});

it('reserves an ancestor index for its own prefix attribute', function (): void {
    rtRegisterPrefixPageIndex(additionalAttributes: ['fixture.secondary' => new ResourceAttributeData('area', 'text', ['prefix'])]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/other']]);
    rtGrant(['fixture.secondary' => ['version' => 1, 'operator' => 'prefix', 'value' => 'policy']]);
    expect(app(PerimeterEvaluatorService::class)->orderedKeys(rtRequest(), null, 3))->toBe([1, 2, 3]);
});

it('RT13 does not hand out the unscoped base query of a perimeter builder', function (): void {
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $paths = null;

    try {
        $paths = PerimeterFixtureModel::query()->forPerimeter(rtRequest())->getQuery()->pluck('path')->all();
    } catch (PerimeterMissingException) {
    }
    expect($paths === null || $paths === ['docs/other'])->toBeTrue('getQuery() returned '.json_encode($paths));
});

it('RT13b flags getQuery() on a registered model in the scanner', function (): void {
    expect((new ResourcePerimeterScanner)->inspect("<?php PerimeterFixtureModel::query()->getQuery()->pluck('path');", ['perimeter_fixtures']))->not->toBe([]);
});

it('RT14 keeps the join guard when models are hydrated from an already scoped builder', function (): void {
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $paths = null;

    try {
        $paths = PerimeterFixtureModel::query()->forPerimeter(rtRequest())->applyScopes()
            ->join('perimeter_fixtures as leak', 'leak.organisation_id', '=', 'perimeter_fixtures.organisation_id')
            ->getModels(['leak.path']);
        $paths = array_map(static fn ($model) => $model->path, $paths);
    } catch (PerimeterMissingException) {
    }
    expect($paths === null || $paths === ['docs/other'])->toBeTrue('getModels() returned '.json_encode($paths));
});

it('reapplies the mandatory perimeter when filters change after scopes were applied', function (): void {
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $scoped = PerimeterFixtureModel::query()->forPerimeter(rtRequest())->applyScopes();
    $models = $scoped->orWhere(static fn (Builder $filters): Builder => $filters->whereKey(3))->getModels();
    expect(array_map(static fn (Model $model): int => (int) $model->getKey(), $models))->toBe([1])
        ->and(PerimeterFixtureModel::query()->forPerimeter(rtRequest())->withGlobalScope('paths', static fn (Builder $builder): Builder => $builder->whereKey(1)->orWhere('id', 3))->pluck('id')->all())
        ->toBe([1])
        ->and($scoped->forPerimeter(rtRequest('export'))->getModels())->toBe([]);
});

it('preserves Laravel nested filters, eager loads and removed scopes on a guarded builder', function (): void {
    rtGrant();
    $query = PerimeterFixtureModel::query()->forPerimeter(rtRequest())
        ->with('existingRelation')
        ->withGlobalScope('only-first', static fn (Builder $builder): Builder => $builder->whereKey(1))
        ->where(static fn (Builder $filter): Builder => $filter->withoutGlobalScope('only-first')->whereKey(2)->with('fixtureRelation'));
    expect($query->pluck('id')->all())->toBe([2])
        ->and(array_keys($query->getEagerLoads()))->toBe(['existingRelation', 'fixtureRelation']);
    $scoped = PerimeterFixtureModel::query()->forPerimeter(rtRequest())->where('id', 2)->applyScopes();
    expect($scoped->getModels('path')[0]->path)->toBe('docs/handbook/chapter');
    expect(PerimeterFixtureModel::query()->forPerimeter(rtRequest())->where('path', null)->exists())->toBeFalse();
});

it('RT15 rejects a correlated subquery select of another protected row', function (): void {
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $leak = null;

    try {
        $leak = PerimeterFixtureModel::query()->forPerimeter(rtRequest())
            ->addSelect(['leak' => DB::table('perimeter_fixtures as other')->select('other.path')->where('other.id', 3)->limit(1)])
            ->get()->pluck('leak')->all();
    } catch (PerimeterMissingException) {
    }
    expect($leak === null || $leak === [null])->toBeTrue('subquery select returned '.json_encode($leak));
});

it('RT16 does not deny a repeatable-read reader because another tenant received a grant', function (): void {
    rtGrant();
    DB::table('users')->insert(['id' => 2, 'name' => 'Another subject']);
    DB::table('principals')->insert(['id' => RT_AGENT, 'organisation_id' => RT_ORGANISATION,
        'name' => 'Another subject', 'type' => 'user', 'user_id' => 2]);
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
        rt2Grant([], RT_SIBLING);
        rtGrant(subject: RT_AGENT);
        DB::setDefaultConnection($connectionName);
        $evaluator = app(PerimeterEvaluatorService::class);
        expect($evaluator->allows(rtRequest(), 1))->toBeTrue()
            ->and($evaluator->orderedKeys(rtRequest(), null, 2))->toBe([1, 2]);
    } finally {
        DB::setDefaultConnection($connectionName);
        $reader->rollBack();
        DB::purge('rt_other');
    }
})->skip(fn () => DB::connection()->getDriverName() === 'sqlite', 'server engines only');

it('RT17 keeps one primary freshness probe for repeated reads on the current transaction', function (): void {
    rtGrant();
    $connectionFactory = app(ConnectionFactory::class);
    $factory = Mockery::mock(ConnectionFactory::class);
    $factory->shouldReceive('make')->once()->andReturnUsing($connectionFactory->make(...));
    $this->app->instance(ResourceEpochService::class, new ResourceEpochService($factory));
    $evaluator = app(PerimeterEvaluatorService::class);
    $connection = DB::connection();
    expect($evaluator->allows(rtRequest(), 1))->toBeTrue();
    $connection->transaction(static function () use ($evaluator, $connection): void {
        expect($evaluator->constraintFor(rtRequest())->query()->getConnection())->toBe($connection);

        for ($number = 0; $number < 5; $number++) {
            expect($evaluator->allows(rtRequest(), 1))->toBeTrue();
        }
    });
})->skip(fn () => DB::connection()->getDriverName() === 'sqlite', 'server engines only');

it('RT18 lists and authorizes on a case-insensitive product column without widening', function (): void {
    Schema::table('perimeter_fixtures', static function (Blueprint $table): void {
        $table->string('area')->collation(match (DB::connection()->getDriverName()) {
            'mysql' => 'utf8mb4_0900_ai_ci',
            'mariadb' => 'utf8mb4_general_ci',
            default => null,
        })->change();
    });
    DB::table('perimeter_fixtures')->where('id', 2)->update(['area' => 'SUPPORT']);
    DB::table('perimeter_fixtures')->where('id', 3)->update(['area' => 'support ']);
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    expect(app(PerimeterEvaluatorService::class)->orderedKeys(rtRequest(), null, 10))->toBe([1])
        ->and(app(PerimeterEvaluatorService::class)->allowsMany(rtRequest(), [1, 2, 3]))->toBe([1]);
})->skip(fn () => ! in_array(DB::connection()->getDriverName(), ['mysql', 'mariadb'], true), 'MySQL family only');

it('RT19 a repeat membership sync of an active principal does not bump the global fence', function (): void {
    config()->set('access.resource_grants.enabled', true);
    $user = SpatieUser::query()->findOrFail(1);
    $directory = app(EloquentPrincipalDirectory::class);
    $before = DB::table('access_locks')->where('name', 'super_admin')->value('version');
    $directory->forMember($user, RT_ORGANISATION);
    $directory->forMember($user, RT_ORGANISATION);
    $after = DB::table('access_locks')->where('name', 'super_admin')->value('version');
    expect($after)->toBe($before);
    DB::table('principals')->where('id', RT_PERSON)->update(['deactivation_reason' => 'erased', 'deactivated_at' => now('UTC')]);
    expect(fn () => $directory->forMember($user, RT_ORGANISATION))->toThrow(LogicException::class, 'The principal was erased');
});

it('tracks only current memberships, assigned or credential-bound roles, and verified audiences', function (): void {
    $instant = '2026-12-01 10:00:00';
    DB::table('user_groups')->insert([
        ['id' => 1, 'name' => 'Current', 'organisation_id' => RT_ORGANISATION, 'public_id' => RT_PERSON, 'deleted_at' => null],
        ['id' => 2, 'name' => 'Other tenant', 'organisation_id' => RT_SIBLING, 'public_id' => RT_SIBLING, 'deleted_at' => null],
        ['id' => 3, 'name' => 'Restorable', 'organisation_id' => RT_ORGANISATION, 'public_id' => RT_PRODUCT, 'deleted_at' => $instant],
        ['id' => 4, 'name' => 'Expired', 'organisation_id' => RT_ORGANISATION, 'public_id' => RT_CEILING, 'deleted_at' => null],
        ['id' => 5, 'name' => 'Future', 'organisation_id' => RT_ORGANISATION, 'public_id' => RT_AGENT, 'deleted_at' => null],
    ]);
    DB::table('user_group_user')->insert([
        ['user_id' => 1, 'user_group_id' => 1, 'starts_at' => $instant, 'expires_at' => null],
        ['user_id' => 1, 'user_group_id' => 2, 'starts_at' => null, 'expires_at' => null],
        ['user_id' => 1, 'user_group_id' => 3, 'starts_at' => null, 'expires_at' => '2026-12-01 10:00:01'],
        ['user_id' => 1, 'user_group_id' => 4, 'starts_at' => null, 'expires_at' => $instant],
        ['user_id' => 1, 'user_group_id' => 5, 'starts_at' => '2026-12-01 10:00:01', 'expires_at' => null],
    ]);
    DB::table('user_groups')->insert(['id' => 6, 'name' => 'Instance', 'organisation_id' => null, 'public_id' => '1791c038-670c-4a46-9967-f6160aef638a', 'is_instance' => true]);
    DB::table('user_groups')->insert(['id' => 7, 'name' => 'Other installation group', 'organisation_id' => null, 'public_id' => '2791c038-670c-4a46-9967-f6160aef638a']);
    DB::table('user_group_user')->insert([['user_id' => 1, 'user_group_id' => 6], ['user_id' => 1, 'user_group_id' => 7]]);
    DB::table('roles')->insert([
        ['id' => 1, 'name' => 'Direct', 'guard_name' => 'web', 'organisation_id' => null, 'public_id' => RT_PERSON],
        ['id' => 2, 'name' => 'Grouped', 'guard_name' => 'web', 'organisation_id' => RT_ORGANISATION, 'public_id' => RT_SIBLING],
        ['id' => 3, 'name' => 'Other guard', 'guard_name' => 'api', 'organisation_id' => RT_ORGANISATION, 'public_id' => RT_PRODUCT],
        ['id' => 4, 'name' => 'Credential', 'guard_name' => 'web', 'organisation_id' => RT_ORGANISATION, 'public_id' => RT_AGENT],
        ['id' => 5, 'name' => 'Other team assignment', 'guard_name' => 'web', 'organisation_id' => null, 'public_id' => RT_CEILING],
        ['id' => 6, 'name' => 'Instance role', 'guard_name' => 'web', 'organisation_id' => null, 'public_id' => '3791c038-670c-4a46-9967-f6160aef638a'],
    ]);
    DB::table('user_group_role')->insert([['user_group_id' => 1, 'role_id' => 2], ['user_group_id' => 1, 'role_id' => 3], ['user_group_id' => 6, 'role_id' => 6]]);
    $model = (new SpatieUser)->getMorphClass();
    DB::table('model_has_roles')->insert([
        ['role_id' => 1, 'model_id' => 1, 'model_type' => $model, 'organisation_id' => RT_ORGANISATION],
        ['role_id' => 5, 'model_id' => 1, 'model_type' => $model, 'organisation_id' => RT_SIBLING],
    ]);
    $profile = rtGrant(['access.role-binding' => ['version' => 1, 'mode' => 'allowlist', 'values' => [RT_AGENT]]], subject: RT_CEILING);
    $actor = new PerimeterActorData(RT_PERSON, RT_ORGANISATION, 'web', RT_CEILING, true, true,
        audiences: ['unregistered'], ownerAudiences: ['fixture.everyone']);
    $subjects = app(PerimeterSubjectsService::class);
    $expected = [
        ResourceEpochService::subject('principal', RT_PERSON),
        ResourceEpochService::subject('group', 1),
        ResourceEpochService::subject('group', 3),
        ResourceEpochService::subject('role', 1),
        ResourceEpochService::subject('role', 2),
        ResourceEpochService::subject('role', 6),
        ResourceEpochService::subject('audience', 'fixture.everyone'),
    ];
    $dependencies = static fn (): array => $subjects->epochSubjects(DB::connection(), $actor, [RT_PERSON], [1], $instant);
    expect($dependencies()[RT_ORGANISATION])->toEqualCanonicalizing([...$expected, ResourceEpochService::subject('role', 4)])
        ->and(array_unique($dependencies()[RT_ORGANISATION]))->toHaveCount(8)
        ->and($dependencies()['instance'])->toEqualCanonicalizing([
            ResourceEpochService::subject('instance-member', 1), ResourceEpochService::subject('group', 6),
        ]);
    DB::table('resource_grants')->where('public_id', $profile)->update(['expires_at' => $instant]);
    expect($dependencies()[RT_ORGANISATION])->toEqualCanonicalizing($expected);
    DB::table('resource_grants')->where('public_id', $profile)->update(['expires_at' => null, 'revoked_at' => $instant]);
    expect($dependencies()[RT_ORGANISATION])->toEqualCanonicalizing($expected);
});

it('RT20 keeps a sparse indexed page beside a prefix without a registered prefix index', function (): void {
    rtGrowFixture();
    $last = (int) DB::table('perimeter_fixtures')->max('id');
    DB::table('perimeter_fixtures')->where('id', '>', $last - 60)->update(['area' => 'rare']);
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['rare']]]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'nothing-matches']]);
    rt2Page('RT20', 45, 0.3);
})->group('red-team-scale', 'resource-scale');

it('RT21 keeps a sparse indexed page beside an ordinal grant', function (): void {
    rtGrowFixture();
    $last = (int) DB::table('perimeter_fixtures')->max('id');
    DB::table('perimeter_fixtures')->where('id', '>', $last - 60)->update(['area' => 'rare']);
    rtRegisterPrefixPageIndex();
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['rare']]]);
    rtGrant(['fixture.visibility' => ['version' => 1, 'operator' => 'at_most', 'level' => 'public']]);
    rt2Page('RT21', 45, 0.3);
})->group('red-team-scale', 'resource-scale');

/** Place 45 tenant matches at the end of the million-record fixture. */
function rt4Sparse(string $column, string $value): void
{
    rtGrowFixture();
    $last = (int) DB::table('perimeter_fixtures')->max('id');
    DB::table('perimeter_fixtures')->where('id', '>', $last - 60)->update([$column => $value]);
}

it('RT24 keeps distant prefix grants selective with a registered ancestor index', function (): void {
    rt4Sparse('path', 'zzz/rare/x');
    rtRegisterPrefixPageIndex();
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'aaa']]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'zzz/rare']]);
    rt2Page('RT24', 45, 0.3);
})->group('red-team-4-scale', 'resource-scale');

it('RT25 keeps a sparse equality lookup beside two disjoint ancestor lookups', function (): void {
    rt4Sparse('area', 'rare');
    rtRegisterPrefixPageIndex();
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['rare']]]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'aaa']]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'zzz']]);
    rt2Page('RT25', 45, 0.3);
})->group('red-team-4-scale', 'resource-scale');

it('RT27 drives a conjunctive grant from sparse equality beside a dense prefix', function (bool $hasPrefixIndex): void {
    rt4Sparse('area', 'rare');

    if ($hasPrefixIndex) {
        rtRegisterPrefixPageIndex();
    }

    rtGrant([
        'fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs'],
        'fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['rare']],
    ]);
    rt2Page($hasPrefixIndex ? 'RT27r' : 'RT27', 45, 0.3);
})->with([false, true])->group('red-team-4-scale', 'resource-scale');

it('prefers indexed equality within one branch and keeps a sibling prefix branch', function (): void {
    rtRegisterPrefixPageIndex(additionalAttributes: ['fixture.unindexed' => new ResourceAttributeData('visibility', 'text', ['equals'])]);
    rtGrant(['access.any-of' => [
        [
            'fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']],
            'fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs'],
        ],
        [
            'fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/handbook'],
            'fixture.unindexed' => ['version' => 1, 'operator' => 'equals', 'value' => 'internal'],
        ],
    ]]);

    $pageSql = null;
    $pageBindings = [];
    rtCapturePageSql($pageSql, $pageBindings);
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->orderedKeys(rtRequest(), null, 2))->toBe([1, 2])
        ->and($evaluator->orderedKeys(rtRequest(), 1, 2))->toBe([2])
        ->and($pageSql)->toContain('not exists (select 1 from resource_grant_terms as access_equality where access_equality.grant_id = access_anchor.grant_id and access_equality.branch = access_anchor.branch and access_equality.operator = ?')
        ->and($pageSql)->toContain('access_equality.constraint_name = ? and access_equality.constraint_version = ? and access_equality.operand_type = ?');
});

it('pages the finite ordinals and exact segments in key order without duplicate or cross-tenant rows', function (): void {
    DB::table('perimeter_fixtures')->where('id', 1)->update(['visibility' => 'public']);
    DB::table('perimeter_fixtures')->where('id', 3)->update(['visibility' => 'restricted']);
    DB::table('perimeter_fixtures')->where('id', 4)->update(['visibility' => 'public']);
    $bound = rtGrant(['fixture.visibility' => ['version' => 1, 'operator' => 'at_most', 'level' => 'internal']]);
    $evaluator = app(PerimeterEvaluatorService::class);
    $pageSql = null;
    $pageBindings = [];
    rtCapturePageSql($pageSql, $pageBindings);
    expect($evaluator->orderedKeys(rtRequest(), null, 50))->toBe([1, 2]);
    expect(preg_match_all('/select \? as operand(.*?) as access_levels/', $pageSql, $levelQueries))->toBeGreaterThanOrEqual(2);

    foreach ($levelQueries[1] as $levelQuery) {
        expect(substr_count($levelQuery, 'select ?'))->toBe(2);
    }

    expect($pageSql)->toContain('access_levels.operand = ? and access_anchor.value_text in (?, ?, ?)')
        ->and($pageSql)->toContain('access_levels.operand = ? and access_anchor.value_text in (?, ?)')
        ->and($pageSql)->toContain('access_levels.operand = ? and access_anchor.value_text in (?)')
        ->and(preg_match('/access_candidate\.path(?: COLLATE \w+)? >= /', $pageSql))->toBe(1)
        ->and(preg_match('/access_candidate\.path(?: COLLATE \w+)? < /', $pageSql))->toBe(1);

    $serializedBindings = implode('|', $pageBindings);
    expect($serializedBindings)->toContain('public|internal|restricted|fixture.visibility')
        ->and($serializedBindings)->toContain('restricted|internal|public|fixture.visibility');

    app(WriteResourceGrantAction::class)->revoke($bound, RT_ORGANISATION, 'revoked');
    rtGrant(['fixture.visibility' => ['version' => 1, 'operator' => 'at_least', 'level' => 'internal']]);
    expect($evaluator->orderedKeys(rtRequest(), null, 50))->toBe([2, 3]);
    rtGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/handbook']]);
    expect($evaluator->orderedKeys(rtRequest(), null, 50))->toBe([2, 3])
        ->and($evaluator->orderedKeys(rtRequest(), 2, 50))->toBe([3]);
});

it('keeps named equality indexes after attributes that require a product compiler', function (bool $hasLegacyIndex): void {
    $compiler = new class implements ResourceConstraintCompilerContract
    {
        public function constrain(Illuminate\Database\Query\Builder $predicate, string $operator, string $candidateColumn, string $operandColumn): void
        {
            $predicate->whereColumn($candidateColumn, '<>', $operandColumn);
        }
    };
    $resource = new ResourceTypeData('fixture.named', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
        'custom.path' => new ResourceAttributeData('path', 'text', ['prefix'], compiler: $compiler),
        'fixed.area' => new ResourceAttributeData('area', 'text', ['equals'], pageIndexName: $hasLegacyIndex ? null : 'perimeter_area_tenant'),
    ], pageIndexAttribute: $hasLegacyIndex ? 'fixed.area' : null, pageIndexName: $hasLegacyIndex ? 'perimeter_area_tenant' : null);
    $plain = new ResourceTypeData('fixture.plain', 'perimeter_fixtures', 'id', 'organisation_id', ['read'],
        attributes: ['plain.area' => new ResourceAttributeData('area', 'text', ['equals'])]);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([$resource, $plain]));
    $request = new PerimeterRequestData($resource->name, 'read', RT_ORGANISATION, new ResourceScopeData('boundary'));
    $writer = app(WriteResourceGrantAction::class);
    $writer->create(new ResourceGrantData(GrantSubjectEnum::Principal, RT_PERSON, RT_ORGANISATION, $resource->name, $request->scope, 'read', GrantEffectEnum::Allow, [
        'custom.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/other'],
    ]), isProvisioning: true);
    $writer->create(new ResourceGrantData(GrantSubjectEnum::Principal, RT_PERSON, RT_ORGANISATION, $resource->name, $request->scope, 'read', GrantEffectEnum::Allow, [
        'fixed.area' => ['version' => 1, 'operator' => 'equals', 'value' => 'support'],
    ]), isProvisioning: true);
    $writer->create(new ResourceGrantData(GrantSubjectEnum::Principal, RT_PERSON, RT_ORGANISATION, $plain->name, $request->scope, 'read', GrantEffectEnum::Allow), isProvisioning: true);

    $pageSql = null;
    $pageBindings = [];
    rtCapturePageSql($pageSql, $pageBindings);
    $evaluator = app(PerimeterEvaluatorService::class);
    $isPostgres = DB::connection()->getDriverName() === 'pgsql';
    expect($evaluator->orderedKeys($request, null, 3))->toBe([1, 2, 3])
        ->and($pageSql)->toContain('order by access_candidate.area asc, access_candidate.id asc '.($isPostgres ? 'offset 0' : 'limit 3'))
        ->and($pageSql)->toContain($isPostgres ? 'access_candidate.area >= ' : 'access_candidate.area = ')
        ->and($pageSql)->not->toContain('select min(access_anchor.value_text')
        ->and($pageBindings)->toContain('fixed.area');
    $plainRequest = new PerimeterRequestData($plain->name, 'read', RT_ORGANISATION, $request->scope);
    expect($evaluator->orderedKeys($plainRequest, 1, 1))->toBe([2])
        ->and($pageSql)->not->toContain('access_page_grants');
})->with([true, false]);

it('validates named indexes on direct equality and ordinal attributes', function (): void {
    foreach ([
        new ResourceAttributeData('area', 'text', ['equals'], pageIndexName: 'invalid-name'),
        new ResourceAttributeData('path', 'text', ['prefix'], pageIndexName: 'path_index'),
        new ResourceAttributeData('area', 'text', ['equals'], relation: new ResourceRelationData('perimeter_prefixes', 'record_id', 'prefix', 'organisation_id'), pageIndexName: 'related_index'),
    ] as $attribute) {
        expect(fn () => new ResourceRegistryService([
            new ResourceTypeData('fixture.indexed', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: ['fixture.index' => $attribute]),
        ]))->toThrow(InvalidArgumentException::class);
    }
});

it('RT22 exposes Laravel base reads while every base mutation is refused', function (): void {
    rtGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $query = PerimeterFixtureModel::query()->forPerimeter(rtRequest())->where('id', '>', 0);
    $base = $query->toBase();
    expect($base->pluck('id')->all())->toBe([1])->and($query->count())->toBe(1)
        ->and(DB::query()->fromSub($base, 'authorized')->count())->toBe(1);

    $values = ['path' => 'changed'];

    foreach ([
        'insert' => [$values], 'insertOrIgnore' => [$values], 'insertOrIgnoreReturning' => [$values],
        'insertGetId' => [$values], 'insertUsing' => [['path'], $base], 'insertOrIgnoreUsing' => [['path'], $base],
        'update' => [$values], 'updateFrom' => [$values], 'updateOrInsert' => [['id' => 1], $values],
        'upsert' => [$values, 'id'], 'increment' => ['id'], 'incrementEach' => [['id' => 1]], 'decrement' => ['id'],
        'decrementEach' => [['id' => 1]], 'delete' => [1], 'truncate' => [],
    ] as $method => $arguments) {
        expect(fn () => (clone $base)->{$method}(...$arguments))->toThrow(PerimeterMissingException::class, 'resource write action');
    }

    $query->setQuery(DB::table('perimeter_fixtures')->where('id', 1));
    expect($query->toBase()->pluck('id')->all())->toBe([1])
        ->and(fn () => $query->truncate())->toThrow(PerimeterMissingException::class, 'resource write action');

    expect(DB::table('perimeter_fixtures')->orderBy('id')->pluck('path')->all())->toBe(['docs/other', 'docs/handbook/chapter', 'docs/handbook-extra', 'docs/handbook']);
});

it('RT23 reconnects only the freshness session when its socket drops', function (): void {
    rtGrant();
    $primary = null;
    rtCaptureFreshnessProbe($primary);
    $evaluator = app(PerimeterEvaluatorService::class);
    $reader = DB::connection();
    $reader->beginTransaction();

    try {
        expect($evaluator->allows(rtRequest(), 1))->toBeTrue();
        $own = $reader->selectOne('select connection_id() as id')->id;
        $probe = $primary->selectOne('select connection_id() as id')->id;
        expect($probe)->not->toBe($own);
        $reader->statement('kill '.(int) $probe);

        expect($evaluator->allows(rtRequest(), 1))->toBeTrue()
            ->and($primary->selectOne('select connection_id() as id')->id)->not->toBe($probe)
            ->and($reader->transactionLevel())->toBe(1)
            ->and($reader->selectOne('select connection_id() as id')->id)->toBe($own);
    } finally {
        $reader->rollBack();
    }
})->skip(fn () => ! in_array(DB::connection()->getDriverName(), ['mysql', 'mariadb'], true), 'MySQL family only');
