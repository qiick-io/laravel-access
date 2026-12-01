<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder as SqlBuilder;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\PerimeterActorResolverContract;
use Qiick\Access\Contracts\ResourceConstraintCompilerContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceCredentialWitnessData;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Data\ResourceSourceData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\GrantSubjectEnum;
use Qiick\Access\Erasure\AccessEraser;
use Qiick\Access\Export\AccessExporter;
use Qiick\Access\Resources\ActivateResourcePolicyAction;
use Qiick\Access\Resources\PerimeterEvaluatorService;
use Qiick\Access\Resources\PerimeterMissingException;
use Qiick\Access\Resources\ResourceGrantContainmentService;
use Qiick\Access\Resources\ResourceRegistryService;
use Qiick\Access\Resources\WriteResourceGrantAction;
use Qiick\Access\Testing\PerimeterConformanceService;
use Qiick\Access\Testing\ResourcePerimeterScanner;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureActorResolver;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureGovernance;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureModel;
use Qiick\Access\Tests\Support\Resources\PerimeterRoleFixtureUser;
use Qiick\Access\Tests\Support\SpatieUser;

pest()->group('engines');

const PERIMETER_ORGANISATION = 'a791c038-670c-4a46-9967-f6160aef638a';
const PERIMETER_SIBLING = 'b791c038-670c-4a46-9967-f6160aef638a';
const PERIMETER_PERSON = 'c791c038-670c-4a46-9967-f6160aef638a';
const PERIMETER_CEILING = 'd791c038-670c-4a46-9967-f6160aef638a';
const PERIMETER_PRODUCT = 'e791c038-670c-4a46-9967-f6160aef638a';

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

    Schema::create('perimeter_fixtures', static function (Blueprint $table): void {
        $table->id();
        $table->uuid('organisation_id');
        $table->uuid('product_id')->index();
        $table->string('area');
        $table->string('path');
        $table->string('visibility');
        $table->index(['organisation_id', 'id'], 'perimeter_ordered_tenant');
    });
    Schema::create('perimeter_audit_fixtures', static function (Blueprint $table): void {
        $table->id();
        $table->string('operation');
    });

    DB::table('users')->insert(['id' => 1, 'name' => 'Fixture subject']);
    DB::table('principals')->insert([
        ['id' => PERIMETER_PERSON, 'organisation_id' => PERIMETER_ORGANISATION, 'type' => 'user', 'name' => 'Fixture person', 'user_id' => 1, 'owner_principal_id' => null],
        ['id' => PERIMETER_CEILING, 'organisation_id' => PERIMETER_ORGANISATION, 'type' => 'ceiling', 'name' => 'Fixture profile', 'user_id' => null, 'owner_principal_id' => PERIMETER_PERSON],
    ]);

    foreach ([1 => ['support', 'docs/other'], 2 => ['policy', 'docs/handbook/chapter'], 3 => ['policy', 'docs/handbook-extra'], 4 => ['support', 'docs/handbook']] as $id => [$area, $path]) {
        DB::table('perimeter_fixtures')->insert(['id' => $id, 'organisation_id' => $id === 4 ? PERIMETER_SIBLING : PERIMETER_ORGANISATION,
            'product_id' => PERIMETER_PRODUCT, 'area' => $area, 'path' => $path, 'visibility' => 'internal']);
    }

    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('fixture.item', 'perimeter_fixtures', 'id', 'organisation_id', ['read', 'export'],
            bundles: ['reader@1' => ['read', 'export']], scopes: ['product' => 'product_id'], attributes: [
                'fixture.area' => new ResourceAttributeData('area', 'text', ['equals']),
                'fixture.path' => new ResourceAttributeData('path', 'text', ['prefix']),
                'fixture.visibility' => new ResourceAttributeData('visibility', 'text', ['at_most'], order: ['public', 'internal', 'restricted']),
            ], model: PerimeterFixtureModel::class),
        new ResourceTypeData('fixture.added', 'perimeter_fixtures', 'id', 'organisation_id', ['read']),
    ], sources: ['fixture.import' => new ResourceSourceData]));
    $this->app->instance(PerimeterActorResolverContract::class, new PerimeterFixtureActorResolver(
        new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web'),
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

function perimeterRequest(string $type = 'fixture.item', string $action = 'read', ?string $organisationId = PERIMETER_ORGANISATION): PerimeterRequestData
{
    return new PerimeterRequestData($type, $action, $organisationId, new ResourceScopeData('boundary'));
}

/** @param array<string, mixed> $constraints */
function createPerimeterGrant(array $constraints = [], GrantEffectEnum $effect = GrantEffectEnum::Allow, string $type = 'fixture.item', string $action = 'read', string $subject = PERIMETER_PERSON): ?string
{
    return app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Principal, $subject, PERIMETER_ORGANISATION, $type, new ResourceScopeData('boundary'),
        $action, $effect, $constraints,
    ));
}

it('reserves deny in storage but refuses it at the write boundary and fails closed on a stored deny', function (): void {
    expect(fn () => createPerimeterGrant(effect: GrantEffectEnum::Deny))->toThrow(InvalidArgumentException::class);
    $grant = createPerimeterGrant();
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeTrue();
    expect(fn () => DB::table('resource_grants')->where('public_id', $grant)->update(['effect' => 'unexpected']))->toThrow(QueryException::class);
    DB::table('resource_grants')->where('public_id', $grant)->update(['effect' => 'deny']);
    createPerimeterGrant();
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
});

it('combines complete scoped grants before ranking and paginating without joining dimensions', function (): void {
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    createPerimeterGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/handbook']]);
    $evaluator = app(PerimeterEvaluatorService::class);
    $constraint = $evaluator->constraintFor(perimeterRequest());
    expect($constraint->query()->orderBy('record_key')->pluck('record_key')->map(intval(...))->all())->toBe([1, 2])
        ->and($constraint->query()->where('record_key', 3)->orWhere('record_key', 4)->count())->toBe(0)
        ->and($evaluator->allows(perimeterRequest(), 2))->toBeTrue()
        ->and($evaluator->allows(perimeterRequest(organisationId: null), 1))->toBeFalse()
        ->and($evaluator->allows(perimeterRequest(action: 'export'), 1))->toBeFalse();
    $siblingScope = new PerimeterRequestData('fixture.item', 'read', PERIMETER_ORGANISATION, new ResourceScopeData('product', PERIMETER_SIBLING));
    expect($evaluator->allows($siblingScope, 1))->toBeFalse();
});

it('treats a tagged empty allowlist and an incomplete term projection as denial', function (): void {
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => []]]);
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
    $grant = createPerimeterGrant(['fixture.visibility' => ['version' => 1, 'operator' => 'at_most', 'level' => 'internal']]);
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeTrue();
    DB::table('resource_grant_terms')->whereIn('grant_id', DB::table('resource_grants')->where('public_id', $grant)->select('id'))->delete();
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
});

it('reads role and scheduled group memberships live in the requested boundary', function (): void {
    $role = DB::table('roles')->insertGetId(['name' => 'reader', 'guard_name' => 'web', 'public_id' => (string) Str::uuid7(), 'organisation_id' => null]);
    app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Role, $role, PERIMETER_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'reader', GrantEffectEnum::Allow, bundleVersion: 1,
    ));
    DB::table('model_has_roles')->insert(['role_id' => $role, 'model_id' => 1, 'model_type' => SpatieUser::class, 'organisation_id' => PERIMETER_SIBLING]);
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeFalse();
    $group = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid7(), 'organisation_id' => PERIMETER_ORGANISATION, 'name' => 'Fixture group']);
    DB::table('user_group_role')->insert(['user_group_id' => $group, 'role_id' => $role]);
    DB::table('user_group_user')->insert(['user_group_id' => $group, 'user_id' => 1, 'starts_at' => '2099-01-01 00:00:00']);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeFalse();
    DB::table('user_group_user')->where('user_group_id', $group)->update(['starts_at' => '2000-01-01 00:00:00']);
    expect($evaluator->allows(perimeterRequest(action: 'export'), 1))->toBeTrue();
    DB::table('user_groups')->where('id', $group)->update(['deleted_at' => now('UTC')]);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeFalse();
});

it('intersects a live credential ceiling and supports explicitly following the owner on a new resource', function (): void {
    createPerimeterGrant();
    createPerimeterGrant(type: 'fixture.added');
    $actors = app(PerimeterActorResolverContract::class);
    $actors->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING, true, true);
    $enumerated = createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]], subject: PERIMETER_CEILING);
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeTrue()
        ->and($evaluator->allows(perimeterRequest(), 2))->toBeFalse()
        ->and($evaluator->allows(perimeterRequest(type: 'fixture.added'), 1))->toBeFalse();
    app(WriteResourceGrantAction::class)->revoke($enumerated, PERIMETER_ORGANISATION, 'replaced');
    createPerimeterGrant(type: ResourceRegistryService::OWNER_EQUIVALENT, action: ResourceRegistryService::FOLLOW_OWNER, subject: PERIMETER_CEILING);
    expect($evaluator->allows(perimeterRequest(type: 'fixture.added'), 1))->toBeTrue();
    DB::table('users')->where('id', 1)->update(['is_active' => false]);
    expect($evaluator->allows(perimeterRequest(type: 'fixture.added'), 1))->toBeFalse();
});

it('rolls back a revoke when the mirror or durable audit fails and does not restore a retired revision', function (): void {
    $writer = app(WriteResourceGrantAction::class);
    $grant = new ResourceGrantData(GrantSubjectEnum::Principal, PERIMETER_PERSON, PERIMETER_ORGANISATION, 'fixture.item',
        new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow,
        source: 'fixture.import', sourcePublicId: (string) Str::uuid7(), sourceSlot: 1, sourceRevision: 1);
    $identity = $writer->create($grant);
    expect($writer->create($grant))->toBe($identity);
    $governance = app(ResourceGrantGovernanceContract::class);
    $governance->shouldRefuse = true;
    expect(fn () => $writer->revoke($identity, PERIMETER_ORGANISATION, 'removed'))->toThrow(RuntimeException::class);
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeTrue();
    $governance->shouldRefuse = false;
    expect($writer->revoke($identity, PERIMETER_ORGANISATION, 'removed'))->toBeTrue()
        ->and($writer->create($grant))->toBeNull()
        ->and(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
});

it('requires a perimeter with or without Eloquent scopes and reauthorizes refresh and restoration', function (): void {
    expect(fn () => PerimeterFixtureModel::query()->withoutGlobalScopes()->count())->toThrow(PerimeterMissingException::class);
    expect(fn () => (new PerimeterFixtureModel)->newQueryForRestoration([1]))->toThrow(PerimeterMissingException::class);
    $grant = createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $model = PerimeterFixtureModel::query()->forPerimeter(perimeterRequest())->where('id', 1)->orWhere('id', 3)->sole();
    expect($model->getKey())->toBe(1)->and($model->fresh()?->getKey())->toBe(1);
    expect(fn () => PerimeterFixtureModel::query()->forPerimeter(perimeterRequest())->where('id', 1)->update(['area' => 'policy']))
        ->toThrow(PerimeterMissingException::class);
    expect(fn () => PerimeterFixtureModel::query()->forPerimeter(perimeterRequest())->where('id', 1)->forceDelete())
        ->toThrow(PerimeterMissingException::class);
    app(WriteResourceGrantAction::class)->revoke($grant, PERIMETER_ORGANISATION, 'removed');
    expect($model->fresh())->toBeNull();
});

it('detects control mutations that bypass listing enforcement or retain a legacy ACL reader', function (): void {
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $expected = ['index' => ['ids' => [1], 'count' => 1]];
    $kit = new PerimeterConformanceService;
    $valid = ['index' => static fn (): array => ['ids' => app(PerimeterEvaluatorService::class)->allowsMany(perimeterRequest(), [1, 2, 3, 4]),
        'count' => app(PerimeterEvaluatorService::class)->constraintFor(perimeterRequest())->query()->count()]];
    $kit->assertSurfaces(['index'], $valid, $expected);
    $unscoped = ['index' => static fn (): array => ['ids' => DB::table('perimeter_fixtures')->orderBy('id')->pluck('id')->all(), 'count' => 4]];
    $lateFilter = ['index' => static fn (): array => ['ids' => [], 'count' => DB::table('perimeter_fixtures')->count()]];
    expect(fn () => $kit->assertSurfaces(['index'], $unscoped, $expected))->toThrow(RuntimeException::class)
        ->and(fn () => $kit->assertSurfaces(['index'], $lateFilter, $expected))->toThrow(RuntimeException::class)
        ->and(fn () => $kit->assertSurfaces(['index', 'api'], $valid, $expected))->toThrow(RuntimeException::class);
    $findings = (new ResourcePerimeterScanner)->inspect("<?php DB::table('collection_permissions')->get();", ['collection_permissions']);
    expect($findings)->toBe([['line' => 1, 'reason' => 'protected-table']]);
});

it('closes an already composed local credential read when the key is revoked', function (): void {
    Schema::create('perimeter_keys', static function (Blueprint $table): void {
        $table->uuid('public_id')->primary();
        $table->uuid('organisation_id');
        $table->uuid('ceiling_principal_id');
        $table->integer('ceiling_version');
        $table->dateTime('revoked_at')->nullable();
        $table->dateTime('expires_at')->nullable();
    });
    $key = (string) Str::uuid7();
    DB::table('perimeter_keys')->insert(['public_id' => $key, 'organisation_id' => PERIMETER_ORGANISATION,
        'ceiling_principal_id' => PERIMETER_CEILING, 'ceiling_version' => 3]);
    createPerimeterGrant();
    createPerimeterGrant(subject: PERIMETER_CEILING);
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(
        PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING, true, true,
        localCredential: new ResourceCredentialWitnessData('perimeter_keys', $key, 3),
    );
    $compiled = app(PerimeterEvaluatorService::class)->constraintFor(perimeterRequest())->query();
    expect((clone $compiled)->where('record_key', 1)->exists())->toBeTrue();
    DB::table('perimeter_keys')->where('public_id', $key)->update(['revoked_at' => now('UTC')]);
    expect($compiled->where('record_key', 1)->exists())->toBeFalse();
});

it('intersects a role-bound credential with the selected live role policy', function (): void {
    $roleUuid = (string) Str::uuid7();
    $role = DB::table('roles')->insertGetId(['name' => 'limited-reader', 'guard_name' => 'web', 'public_id' => $roleUuid, 'organisation_id' => PERIMETER_ORGANISATION]);
    createPerimeterGrant();
    $roleGrant = app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Role, $role, PERIMETER_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow,
        ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]],
    ));
    createPerimeterGrant(['access.role-binding' => ['version' => 1, 'mode' => 'allowlist', 'values' => [$roleUuid]]], subject: PERIMETER_CEILING);
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING, true, true);
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeTrue()->and($evaluator->allows(perimeterRequest(), 2))->toBeFalse();
    app(WriteResourceGrantAction::class)->revoke($roleGrant, PERIMETER_ORGANISATION, 'role-changed');
    expect($evaluator->allows(perimeterRequest(), 1))->toBeFalse();
});

it('applies the same cell predicate independently from the parent grant', function (): void {
    Schema::create('perimeter_fields', static function (Blueprint $table): void {
        $table->unsignedBigInteger('item_id');
        $table->uuid('organisation_id');
        $table->string('field_name');
    });
    DB::table('perimeter_fields')->insert([
        ['item_id' => 1, 'organisation_id' => PERIMETER_ORGANISATION, 'field_name' => 'title'],
        ['item_id' => 1, 'organisation_id' => PERIMETER_ORGANISATION, 'field_name' => 'private_note'],
        ['item_id' => 2, 'organisation_id' => PERIMETER_ORGANISATION, 'field_name' => 'title'],
    ]);
    $previous = app(ResourceRegistryService::class);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        ...$previous->types(),
        new ResourceTypeData('fixture.field', 'perimeter_fields', 'item_id', 'organisation_id', ['read'],
            attributes: ['fixture.fields' => new ResourceAttributeData('field_name', 'text', ['equals'])],
            fieldColumn: 'field_name', parentType: 'fixture.item'),
    ]));
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    createPerimeterGrant(['fixture.fields' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['title']]], type: 'fixture.field');
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->fieldsFor(perimeterRequest('fixture.field'), 1))->toBe(['title'])
        ->and($evaluator->fieldsFor(perimeterRequest('fixture.field'), 2))->toBe([]);
});

it('contains a product operator in its typed term and tenant boundary', function (): void {
    $operator = new class implements ResourceConstraintCompilerContract
    {
        public function constrain(SqlBuilder $predicate, string $operator, string $candidateColumn, string $operandColumn): void
        {
            $predicate->whereColumn($candidateColumn, '<>', $operandColumn);
        }
    };
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('fixture.custom', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
            'fixture.area' => new ResourceAttributeData('area', 'text', ['other_area'], compiler: $operator),
        ]),
    ]));
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'operator' => 'other_area', 'value' => 'policy']], type: 'fixture.custom');
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->allows(perimeterRequest('fixture.custom'), 1))->toBeTrue()
        ->and($evaluator->allows(perimeterRequest('fixture.custom'), 2))->toBeFalse()
        ->and($evaluator->allows(perimeterRequest('fixture.custom'), 4))->toBeFalse();
});

it('keeps hidden rows out of authorized cursor pages and observable response metadata', function (): void {
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $evaluator = app(PerimeterEvaluatorService::class);
    $request = perimeterRequest();
    $expected = ['ids' => [1], 'count' => 1];
    $fixture = static fn (): array => ['ids' => $evaluator->orderedKeys($request, null, 2), 'count' => $evaluator->constraintFor($request)->query()->count()];
    $inventory = ['index', 'search', 'api', 'mcp', 'export'];
    (new PerimeterConformanceService)->assertHiddenRowsAreUnobservable(
        $inventory,
        array_fill_keys($inventory, $fixture),
        array_fill_keys($inventory, $expected),
        static function (): void {
            DB::table('perimeter_fixtures')->insert(['id' => 99, 'organisation_id' => PERIMETER_ORGANISATION,
                'product_id' => PERIMETER_PRODUCT, 'area' => 'policy', 'path' => 'docs/hidden', 'visibility' => 'restricted']);
        },
    );
    expect($evaluator->orderedKeys($request, 1, 2))->toBe([]);
});

it('exports and erases owned grants and their indexed terms through the existing privacy entry points', function (): void {
    $identity = createPerimeterGrant();
    createPerimeterGrant(subject: PERIMETER_CEILING);
    $userPublicId = (string) Str::uuid7();
    $export = app(AccessExporter::class)->export('1', $userPublicId, organisationId: PERIMETER_ORGANISATION);
    expect($export['resource_grants']['rows'])->toHaveCount(2)
        ->and(array_column($export['resource_grants']['rows'], 'public_id'))->toContain($identity);
    $eraser = app(AccessEraser::class);
    $dryRun = $eraser->erase('1', $userPublicId, AccessEraser::DELETE, organisationId: PERIMETER_ORGANISATION, dryRun: true);
    expect($dryRun->stores['resource_grants']['deleted'])->toBe(2)
        ->and(DB::table('resource_grants')->count())->toBe(2);
    $live = $eraser->erase('1', $userPublicId, AccessEraser::DELETE, organisationId: PERIMETER_ORGANISATION);
    expect($live->stores['resource_grants']['deleted'])->toBe(2)
        ->and(DB::table('resource_grant_terms')->count())->toBe(0)
        ->and(DB::table('perimeter_audit_fixtures')->where('operation', 'erase')->count())->toBe(2);
});

it('keeps stable action and ordinal references in delegation proofs', function (): void {
    $scope = new ResourceScopeData('boundary');
    $generate = static fn (string $action = 'read', ?int $bundle = null, array $limits = []): ResourceGrantData => new ResourceGrantData(
        GrantSubjectEnum::Principal, PERIMETER_PERSON, PERIMETER_ORGANISATION, 'fixture.item', $scope, $action, GrantEffectEnum::Allow, $limits, $bundle,
    );
    $containment = app(ResourceGrantContainmentService::class);
    expect($containment->covers($generate(), $generate('reader', 1)))->toBeFalse()
        ->and($containment->covers($generate('reader', 1), $generate('reader', 1)))->toBeTrue();
    $public = $generate(limits: ['fixture.visibility' => ['version' => 1, 'operator' => 'at_most', 'level' => 'public']]);
    $internal = $generate(limits: ['fixture.visibility' => ['version' => 1, 'operator' => 'at_most', 'level' => 'internal']]);
    expect($containment->covers($internal, $public))->toBeTrue()->and($containment->covers($public, $internal))->toBeFalse();
});

it('fails closed after activating a newer registry and rejects direct Spatie role mutation', function (): void {
    createPerimeterGrant();
    $old = app(PerimeterEvaluatorService::class);
    expect($old->allows(perimeterRequest(), 1))->toBeTrue();
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService(app(ResourceRegistryService::class)->types(), revision: 2));
    app(ActivateResourcePolicyAction::class)->execute(1);
    expect($old->allows(perimeterRequest(), 1))->toBeFalse()
        ->and(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeTrue()
        ->and(fn () => (new PerimeterRoleFixtureUser)->assignRole(1))->toThrow(LogicException::class);
});

it('keeps selective SQL and page reads indexed with one thousand grants and one million rows', function (): void {
    // Double the fixture inside the database so the gate does not benchmark
    // PHP fixture serialization or perform a million SQL round trips.
    for ($size = 4; $size < 1048576; $size *= 2) {
        DB::table('perimeter_fixtures')->insertUsing(
            ['id', 'organisation_id', 'product_id', 'area', 'path', 'visibility'],
            DB::table('perimeter_fixtures')->selectRaw('id + ? as id, organisation_id, product_id, area, path, visibility', [$size]),
        );
    }

    $role = DB::table('roles')->insertGetId(['name' => 'scale-role', 'guard_name' => 'web', 'public_id' => (string) Str::uuid7(),
        'organisation_id' => PERIMETER_ORGANISATION]);
    $groups = [];
    $memberships = [];
    $groupRoles = [];

    for ($number = 1; $number <= 100; $number++) {
        $groups[] = ['id' => $number, 'public_id' => (string) Str::uuid7(), 'organisation_id' => PERIMETER_ORGANISATION, 'name' => 'Group '.$number];
        $memberships[] = ['user_group_id' => $number, 'user_id' => 1];
        $groupRoles[] = ['user_group_id' => $number, 'role_id' => $role];
    }

    DB::table('user_groups')->insert($groups);
    DB::table('user_group_user')->insert($memberships);
    DB::table('user_group_role')->insert($groupRoles);
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    createPerimeterGrant(subject: PERIMETER_CEILING);
    $referenceGrant = (array) DB::table('resource_grants')->where('principal_id', PERIMETER_PERSON)->first();
    $referenceTerm = (array) DB::table('resource_grant_terms')->where('grant_id', $referenceGrant['id'])->first();
    unset($referenceGrant['is_live']);

    for ($offset = 0; $offset < 1060; $offset += 20) {
        $grants = [];
        $terms = [];

        for ($position = $offset; $position < $offset + 20; $position++) {
            $shard = $position % 10;
            $grantId = $position + 100;
            $grants[] = [...$referenceGrant, 'id' => $grantId, 'public_id' => (string) Str::uuid7(),
                'principal_id' => $shard < 8 ? PERIMETER_PERSON : null,
                'role_id' => $shard === 8 ? $role : null,
                'user_group_id' => $shard === 9 ? ($position % 100) + 1 : null,
                'subject_kind' => $shard === 8 ? 'role' : ($shard === 9 ? 'group' : 'principal'),
                'expires_at' => $position % 20 === 0 ? '2000-01-01 00:00:00' : null];
            $terms[] = [...$referenceTerm, 'grant_id' => $grantId];
        }

        DB::table('resource_grants')->insert($grants);
        DB::table('resource_grant_terms')->insert($terms);
    }

    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING, true, true);
    $evaluator = app(PerimeterEvaluatorService::class);
    $constraint = $evaluator->constraintFor(perimeterRequest());
    $selective = $constraint->query()->where('record_key', 1)->limit(1);
    $connection = DB::connection();
    $connection->statement(match ($connection->getDriverName()) {
        'mysql', 'mariadb' => 'ANALYZE TABLE perimeter_fixtures, resource_grants, resource_grant_terms',
        default => 'ANALYZE',
    });
    match ($connection->getDriverName()) {
        'mysql' => $connection->statement('SET SESSION max_execution_time = 4000'),
        'mariadb' => $connection->statement('SET SESSION max_statement_time = 4'),
        'pgsql' => $connection->statement("SET statement_timeout = '4s'"),
        default => null,
    };
    $explain = match ($connection->getDriverName()) {
        'sqlite' => 'EXPLAIN QUERY PLAN ',
        'pgsql' => 'EXPLAIN (FORMAT JSON) ',
        default => 'EXPLAIN FORMAT=JSON ',
    };
    $plan = json_encode($connection->select($explain.$selective->toSql(), $selective->getBindings(), false), JSON_THROW_ON_ERROR);
    expect($plan)->toMatch('/(?:PRIMARY|perimeter_fixtures_pkey|perimeter_ordered_tenant|INTEGER PRIMARY KEY)/i')
        ->and(count($selective->getBindings()))->toBeLessThan(250)
        ->and(DB::table('perimeter_fixtures')->count())->toBe(1048576);

    $selectiveSamples = [];
    $pageSamples = [];

    for ($iteration = 0; $iteration < 33; $iteration++) {
        $start = hrtime(true);
        expect($constraint->query()->where('record_key', 1)->exists())->toBeTrue();
        $selected = hrtime(true);
        $page = $evaluator->orderedKeys(perimeterRequest(), null, 50);
        expect($page)->toHaveCount(50)->and(in_array(3, $page, true))->toBeFalse();

        if ($iteration >= 3) {
            $selectiveSamples[] = ($selected - $start) / 1000000000;
            $pageSamples[] = (hrtime(true) - $selected) / 1000000000;
        }
    }

    sort($selectiveSamples);
    sort($pageSamples);
    expect($selectiveSamples[28])->toBeLessThan(1.0)
        ->and($pageSamples[28])->toBeLessThan(1.0);
})->group('resource-scale');
