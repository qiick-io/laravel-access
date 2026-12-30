<?php

declare(strict_types=1);

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Migrations\Migrator;
use Illuminate\Database\Query\Builder as SqlBuilder;
use Illuminate\Database\Query\Grammars\SQLiteGrammar;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as LaravelUser;
use Illuminate\Foundation\Http\Events\RequestHandled;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Queue\Events\JobFailed;
use Illuminate\Queue\Events\JobProcessed;
use Illuminate\Queue\Events\JobProcessing;
use Illuminate\Queue\Jobs\SyncJob;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;
use Qiick\Access\Console\Commands\PruneResourceGrantsCommand;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Contracts\GroupRoleSourceContract;
use Qiick\Access\Contracts\GroupRoleWriteSourceContract;
use Qiick\Access\Contracts\ListsAllGroupRolesContract;
use Qiick\Access\Contracts\PerimeterActorResolverContract;
use Qiick\Access\Contracts\PrincipalDirectoryContract;
use Qiick\Access\Contracts\PrincipalNarrowingContract;
use Qiick\Access\Contracts\ResourceConstraintCompilerContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Contracts\ResourceRoleDelegationContract;
use Qiick\Access\Contracts\TeamContextContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceCredentialWitnessData;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Data\ResourceRelationData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Data\ResourceSourceData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Enums\BypassReasonEnum;
use Qiick\Access\Enums\DeactivationReasonEnum;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\GrantSubjectEnum;
use Qiick\Access\Erasure\AccessEraser;
use Qiick\Access\Events\PrincipalDeactivatedEvent;
use Qiick\Access\Events\ResourceGrantCreatedEvent;
use Qiick\Access\Events\ResourceGrantRevokedEvent;
use Qiick\Access\ExclusiveSuperAdminException;
use Qiick\Access\Export\AccessExporter;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Groups\UserGroupAssignmentPivot;
use Qiick\Access\Groups\UserGroupPolicy;
use Qiick\Access\Groups\WriteResourceGroupAction;
use Qiick\Access\Laravel\AccessBootChecks;
use Qiick\Access\Laravel\ResourceAccessServiceProvider;
use Qiick\Access\Principals\Principal;
use Qiick\Access\Resources\ActivateResourcePolicyAction;
use Qiick\Access\Resources\CredentialCeilingService;
use Qiick\Access\Resources\GuardsResourcePerimeterTrait;
use Qiick\Access\Resources\GuardsResourceRoleWritesTrait;
use Qiick\Access\Resources\PerimeterBuilder;
use Qiick\Access\Resources\PerimeterEvaluatorService;
use Qiick\Access\Resources\PerimeterMissingException;
use Qiick\Access\Resources\PerimeterSubjectsService;
use Qiick\Access\Resources\ResourceDelegationService;
use Qiick\Access\Resources\ResourceEpochService;
use Qiick\Access\Resources\ResourceGrantContainmentService;
use Qiick\Access\Resources\ResourceGrantInventoryService;
use Qiick\Access\Resources\ResourceMaintenanceService;
use Qiick\Access\Resources\ResourceRegistryService;
use Qiick\Access\Resources\ResourceRoleWriteContextService;
use Qiick\Access\Resources\SyncResourceRolesAction;
use Qiick\Access\Resources\WriteResourceGrantAction;
use Qiick\Access\SuperAdminGuard;
use Qiick\Access\Testing\PerimeterConformanceService;
use Qiick\Access\Testing\ResourcePerimeterScanner;
use Qiick\Access\Tests\Support\Resources\LegacyPerimeterReadService;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureActorResolver;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureGovernance;
use Qiick\Access\Tests\Support\Resources\PerimeterFixtureModel;
use Qiick\Access\Tests\Support\Resources\PerimeterRoleFixtureUser;
use Qiick\Access\Tests\Support\SpatieUser;
use Spatie\Permission\Events\RoleAttachedEvent;
use Spatie\Permission\Events\RoleDetachedEvent;
use Spatie\Permission\Models\Role;
use Spatie\Permission\PermissionRegistrar;

pest()->group('engines');

const PERIMETER_ORGANISATION = 'a791c038-670c-4a46-9967-f6160aef638a';
const PERIMETER_SIBLING = 'b791c038-670c-4a46-9967-f6160aef638a';
const PERIMETER_USER = 'f791c038-670c-4a46-9967-f6160aef638a';
const PERIMETER_PERSON = 'c791c038-670c-4a46-9967-f6160aef638a';
const PERIMETER_CEILING = 'd791c038-670c-4a46-9967-f6160aef638a';
const PERIMETER_PRODUCT = 'e791c038-670c-4a46-9967-f6160aef638a';

beforeEach(function (): void {
    foreach (['resource_grant_registry', 'resource_grant_epochs', 'resource_grant_terms', 'resource_grant_source_slots', 'resource_grants', 'principals', 'user_group_role', 'user_group_user',
        'user_groups', 'model_has_roles', 'roles', 'users', 'perimeter_fixtures', 'perimeter_audit_fixtures', 'perimeter_keys', 'perimeter_fields', 'perimeter_text_users', 'perimeter_user_tags'] as $table) {
        Schema::dropIfExists($table);
    }

    config()->set('auth.providers.users.model', SpatieUser::class);
    config()->set('permission.teams', true);
    config()->set('permission.column_names.team_foreign_key', 'organisation_id');
    Schema::create('users', static function (Blueprint $table): void {
        $table->id();
        $table->string('name');
        $table->uuid('public_id')->nullable()->unique();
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

    $pathCollation = DB::connection()->getDriverName() === 'sqlite' ? 'NOCASE' : null;
    Schema::create('perimeter_fixtures', static function (Blueprint $table) use ($pathCollation): void {
        $table->id();
        $table->uuid('organisation_id');
        $table->uuid('product_id')->index();
        $table->string('area');
        $table->string('path')->nullable()->collation($pathCollation);
        $table->string('visibility');
        $table->index(['organisation_id', 'id'], 'perimeter_ordered_tenant');
    });
    Schema::create('perimeter_audit_fixtures', static function (Blueprint $table): void {
        $table->id();
        $table->string('operation');
    });

    DB::table('users')->insert(['id' => 1, 'name' => 'Fixture subject', 'public_id' => PERIMETER_USER]);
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
            bundles: ['exporter@2' => ['export'], 'reader@1' => ['read', 'export']], scopes: ['product' => 'product_id'], attributes: [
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
    foreach (['resource_grant_registry', 'resource_grant_epochs', 'resource_grant_terms', 'resource_grant_source_slots', 'resource_grants', 'principals', 'user_group_role', 'user_group_user',
        'user_groups', 'model_has_permissions', 'role_has_permissions', 'permissions', 'model_has_roles', 'roles', 'users',
        'perimeter_fixtures', 'perimeter_audit_fixtures', 'perimeter_keys', 'perimeter_fields', 'perimeter_relations', 'perimeter_sources', 'perimeter_text_users', 'perimeter_user_tags'] as $table) {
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
    ), isProvisioning: true);
}

/** Replaces one or more dimensions of a valid grant so each refusal has an independent witness. */
function proposedPerimeterGrant(array $overrides = []): ResourceGrantData
{
    return new ResourceGrantData(...array_replace([
        'subjectKind' => GrantSubjectEnum::Principal,
        'subject' => PERIMETER_PERSON,
        'organisationId' => PERIMETER_ORGANISATION,
        'resourceType' => 'fixture.item',
        'scope' => new ResourceScopeData('boundary'),
        'actionKey' => 'read',
        'effect' => GrantEffectEnum::Allow,
    ], $overrides));
}

/** Provision the Spatie relations required by the real group and role actions. */
function configurePerimeterRoleContext(?string $boundary, ?SpatieUser $actor = null): void
{
    Schema::create('permissions', static function (Blueprint $table): void {
        $table->id();
        $table->string('name');
        $table->string('guard_name');
    });
    Schema::create('model_has_permissions', static function (Blueprint $table): void {
        $table->foreignId('permission_id');
        $table->foreignId('model_id');
        $table->string('model_type');
        $table->uuid('organisation_id')->nullable();
    });
    Schema::create('role_has_permissions', static function (Blueprint $table): void {
        $table->foreignId('permission_id');
        $table->foreignId('role_id');
    });
    app(PermissionRegistrar::class)->initializeCache();
    app(PermissionRegistrar::class)->setPermissionsTeamId($boundary);
    app()->scoped(ResourceRoleWriteContextService::class);
    app()->instance(TeamContextContract::class, Mockery::mock(TeamContextContract::class, ['currentId' => $boundary]));
    app()->instance(ActorResolverContract::class, Mockery::mock(ActorResolverContract::class, [
        'current' => new ActorContextData(ActorKindEnum::WebSession, $actor ?? SpatieUser::query()->findOrFail(1)),
    ]));
}

it('requires a bound human actor before ordinary role and membership writes', function (ActorKindEnum $kind): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $user = PerimeterRoleFixtureUser::query()->findOrFail(1);
    $group = perimeterUserGroup();
    app()->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    app()->instance(ActorResolverContract::class, Mockery::mock(ActorResolverContract::class, [
        'current' => new ActorContextData($kind, null),
    ]));

    expect(fn () => app(SyncResourceRolesAction::class)->execute($user, [], PERIMETER_ORGANISATION))
        ->toThrow(LogicException::class, 'bound human actor')
        ->and(fn () => app(WriteResourceGroupAction::class)->removeMember($group, $user))
        ->toThrow(LogicException::class, 'bound human actor');
})->with([ActorKindEnum::Unattended, ActorKindEnum::ApiKey]);

it('requires verified API context and product approval for provisioned group removal', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $group = perimeterUserGroup();
    app()->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    $governance = Mockery::mock(ResourceGrantGovernanceContract::class);
    $governance->shouldReceive('authorize')->once()->with(PERIMETER_ORGANISATION, 'provision-group-delete')
        ->andThrow(new LogicException('Removal is outside credential scope.'));
    app()->instance(ResourceGrantGovernanceContract::class, $governance);

    foreach ([null, 'unverified', (string) Str::uuid()] as $credentialUuid) {
        app()->instance(ActorResolverContract::class, Mockery::mock(ActorResolverContract::class, [
            'current' => new ActorContextData(ActorKindEnum::ApiKey, null, $credentialUuid),
        ]));
        expect(fn () => app(WriteResourceGroupAction::class)->delete($group, isProvisioning: true))
            ->toThrow(LogicException::class, Str::isUuid($credentialUuid) ? 'outside credential scope' : 'verified credential');
    }

    expect(UserGroup::query()->whereKey($group->getKey())->exists())->toBeTrue();
});

it('permits authorised provisioned group removals for system and verified API actors', function (ActorKindEnum $kind): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $user = SpatieUser::query()->findOrFail(1);
    $group = perimeterUserGroup();
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->once();
    app()->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);
    $action->addMember($group, $user, isProvisioning: true);

    app()->instance(ActorResolverContract::class, Mockery::mock(ActorResolverContract::class, [
        'current' => new ActorContextData($kind, null, $kind === ActorKindEnum::ApiKey ? (string) Str::uuid() : null),
    ]));
    $action = app(WriteResourceGroupAction::class);
    $governance = Mockery::mock(ResourceGrantGovernanceContract::class);
    $governance->shouldReceive('authorize')->once()->with(PERIMETER_ORGANISATION, 'provision-group-member-removal')->andReturnNull();
    $governance->shouldReceive('authorize')->once()->with(PERIMETER_ORGANISATION, 'provision-group-delete')->andReturnNull();
    $governance->shouldReceive('authorize')->once()->with(PERIMETER_ORGANISATION, 'provision-group-force-delete')->andReturnNull();
    $governance->shouldReceive('record')->times(3);
    app()->instance(ResourceGrantGovernanceContract::class, $governance);
    $action = app(WriteResourceGroupAction::class);

    $action->removeMember($group, $user, isProvisioning: true);
    expect($group->members()->exists())->toBeFalse();

    $action->delete($group, isProvisioning: true);
    expect($group->fresh()?->trashed())->toBeTrue();

    $action->forceDelete($group, isProvisioning: true);
    expect(UserGroup::withTrashed()->whereKey($group->getKey())->exists())->toBeFalse();
})->with([ActorKindEnum::Unattended, ActorKindEnum::ApiKey]);

it('preserves scheduled super-admin protections during provisioned group removal', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $member = SpatieUser::query()->findOrFail(1);
    $organisationGroup = perimeterUserGroup();
    $instanceGroup = perimeterUserGroup(null, true);
    $startsAt = new DateTimeImmutable('2099-01-01 UTC');
    $instanceGroup->roles()->attach(perimeterFixtureRole('super-admin', null));
    $instanceGroup->members()->attach($member, ['starts_at' => $startsAt->format('Y-m-d H:i:s')]);
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->once();
    app()->instance(ResourceRoleDelegationContract::class, $delegation);
    app()->instance(ActorResolverContract::class, Mockery::mock(ActorResolverContract::class, [
        'current' => new ActorContextData(ActorKindEnum::Unattended, null),
    ]));
    $action = app(WriteResourceGroupAction::class);

    $action->addMember($organisationGroup, $member, startsAt: $startsAt, isProvisioning: true);

    expect($organisationGroup->members()->sole()->pivot->starts_at)->toBe('2099-01-01 00:00:00')
        ->and(app(EffectivePermissionResolver::class)->hasScheduledSuperAdminRole($member))->toBeTrue()
        ->and(fn () => $action->removeMember($organisationGroup, $member, isProvisioning: true))
        ->toThrow(ExclusiveSuperAdminException::class, 'scheduled super-admin grant')
        ->and($organisationGroup->members()->count())->toBe(1);
});

function perimeterUserGroup(?string $boundary = PERIMETER_ORGANISATION, bool $isInstance = false): UserGroup
{
    $group = new UserGroup(['name' => (string) Str::uuid7(), 'metadata' => ['managed' => true]]);
    $group->forceFill(['organisation_id' => $boundary, 'is_instance' => $isInstance])->save();

    return $group;
}

function perimeterFixtureRole(string $name, ?string $boundary = PERIMETER_ORGANISATION): int
{
    return (int) DB::table('roles')->insertGetId(['name' => $name, 'guard_name' => 'web', 'public_id' => (string) Str::uuid7(), 'organisation_id' => $boundary]);
}

function perimeterRolePublicId(int $role): string
{
    return (string) DB::table('roles')->where('id', $role)->value('public_id');
}

function perimeterEpoch(?string $boundary, string $kind, int|string $identity): int
{
    return (int) DB::table('resource_grant_epochs')->where('boundary_key', $boundary ?? 'instance')
        ->where('subject_key', ResourceEpochService::subject($kind, $identity))->value('version');
}

it('stores UTC dates and agrees on principal expiry with a non-UTC application timezone', function (): void {
    $previousTimezone = date_default_timezone_get();
    config()->set('app.timezone', 'Europe/Rome');
    date_default_timezone_set('Europe/Rome');
    $this->travelTo(new DateTimeImmutable('2026-07-12T11:00:00+02:00'));

    try {
        $directory = app(PrincipalDirectoryContract::class);
        $principal = $directory->createService('service', PERIMETER_ORGANISATION, 'UTC principal');
        $principal->forceFill(['expires_at' => '2026-07-12'])->save();
        $dateOnly = (new Principal)->setDateFormat('Y-m-d')->setRawAttributes(['expires_at' => '2026-07-12']);
        expect($principal->fresh()->getRawOriginal('expires_at'))->toBe('2026-07-12 00:00:00')
            ->and($dateOnly->expires_at->toIso8601ZuluString())->toBe('2026-07-12T00:00:00Z');

        $expiresAt = now()->subMinutes(30);
        $principal->forceFill(['expires_at' => $expiresAt])->save();
        $principal->refresh();

        expect($expiresAt->format('P'))->toBe('+02:00')
            ->and($principal->getRawOriginal('created_at'))->toBe('2026-07-12 09:00:00')
            ->and($principal->getRawOriginal('expires_at'))->toBe('2026-07-12 08:30:00')
            ->and($principal->expires_at->toIso8601ZuluString())->toBe('2026-07-12T08:30:00Z')
            ->and($directory->isActive($principal->id))->toBeFalse()
            ->and(Principal::query()->active()->whereKey($principal->id)->exists())->toBeFalse()
            ->and(app(PerimeterSubjectsService::class)->chain(DB::connection(), $principal->id, PERIMETER_ORGANISATION, '2026-07-12 09:00:00'))->toBe([]);

        $principal->forceFill(['expires_at' => '2026-07-12T11:30:00+02:00'])->save();
        expect($principal->fresh()->getRawOriginal('expires_at'))->toBe('2026-07-12 09:30:00')
            ->and($directory->isActive($principal->id))->toBeTrue()
            ->and(Principal::query()->active()->whereKey($principal->id)->exists())->toBeTrue()
            ->and(app(PerimeterSubjectsService::class)->chain(DB::connection(), $principal->id, PERIMETER_ORGANISATION, '2026-07-12 09:00:00'))->toHaveCount(1);

        $directory->deactivate($principal, DeactivationReasonEnum::Admin);
        expect($principal->fresh()->getRawOriginal('deactivated_at'))->toBe('2026-07-12 09:00:00');

        $group = perimeterUserGroup();
        $group->members()->attach(1, ['starts_at' => now(), 'expires_at' => new DateTimeImmutable('2026-07-12T12:00:00+02:00')]);
        $membership = DB::table('user_group_user')->where('user_group_id', $group->id);
        expect((array) $membership->first())->toMatchArray([
            'starts_at' => '2026-07-12 09:00:00', 'expires_at' => '2026-07-12 10:00:00',
            'created_at' => '2026-07-12 09:00:00', 'updated_at' => '2026-07-12 09:00:00',
        ])->and($group->getRawOriginal('created_at'))->toBe('2026-07-12 09:00:00');

        $explicitTimestampGroup = perimeterUserGroup();
        $explicitTimestampGroup->members()->attach(1, ['created_at' => now()->subHour(), 'updated_at' => now()->subMinutes(30)]);
        $explicitTimestamps = DB::table('user_group_user')->where('user_group_id', $explicitTimestampGroup->id)->first();
        expect($explicitTimestamps->created_at)->toBe('2026-07-12 08:00:00')
            ->and($explicitTimestamps->updated_at)->toBe('2026-07-12 08:30:00');

        $directPivot = new UserGroupAssignmentPivot;
        $directPivot->forceFill(['starts_at' => now(), 'expires_at' => now()->addHour()]);
        expect($directPivot->getAttributes())->toMatchArray(['starts_at' => '2026-07-12 09:00:00', 'expires_at' => '2026-07-12 10:00:00']);

        $group->delete();
        expect($group->getRawOriginal('deleted_at'))->toBe('2026-07-12 09:00:00');

        $this->travel(15)->minutes();
        $explicitTimestampGroup->members()->updateExistingPivot(1, ['expires_at' => now()->addHour()]);
        $updated = DB::table('user_group_user')->where('user_group_id', $explicitTimestampGroup->id)->first();
        expect($updated->created_at)->toBe('2026-07-12 08:00:00')
            ->and($updated->updated_at)->toBe('2026-07-12 09:15:00')
            ->and($updated->expires_at)->toBe('2026-07-12 10:15:00');
    } finally {
        $this->travelBack();
        date_default_timezone_set($previousTimezone);
    }
});

it('retains the full provisioning source and tagged hash envelopes', function (): void {
    $source = str_pad('microsoft-entra-id.', 96, 'a');
    $group = perimeterUserGroup();
    $group->forceFill(['source' => $source, 'external_id' => 'group'])->save();
    $group->members()->attach(1, ['source' => $source]);
    $principal = Principal::query()->findOrFail(PERIMETER_PERSON);
    $principal->forceFill(['source' => $source, 'external_id' => 'person'])->save();

    $grantId = createPerimeterGrant();
    $digest = DB::table('resource_grants')->where('public_id', $grantId)->value('predicate_digest');
    $epoch = DB::table('resource_grant_epochs')->where('boundary_key', PERIMETER_ORGANISATION)->value('subject_key');

    expect($group->fresh()->source)->toBe($source)
        ->and($group->members()->sole()->pivot->source)->toBe($source)
        ->and($principal->fresh()->source)->toBe($source)
        ->and($digest)->toBe('sha256:v1:'.hash('sha256', '{}'))
        ->and($epoch)->toBe('sha256:v1:'.hash('sha256', 'principal:'.PERIMETER_PERSON));
});

it('gives groups stable public identity and exposes scheduled member and role metadata', function (): void {
    $group = perimeterUserGroup(PERIMETER_ORGANISATION);
    $strictGroup = new class extends UserGroup
    {
        protected $guarded = ['*'];
    };
    $extendedGroup = new class extends UserGroup
    {
        protected $guarded = ['managed_field' => 'source'];

        protected $fillable = ['organisation_id', 'name', 'source_connection_public_id'];
    };
    $managed = ['id', 'public_id', 'organisation_id', 'is_instance', 'source', 'source_connection_public_id', 'external_id', 'deleted_at',
        'organisation_key', 'source_connection_key', 'deletion_key'];
    expect($strictGroup->getGuarded())->toBe(['*'])
        ->and($extendedGroup->getGuarded())->toBe(['source', ...array_diff($managed, ['source'])])
        ->and($extendedGroup->getFillable())->toBe(['name']);
    $extendedGroup->mergeGuarded(['source', 'description']);
    expect($extendedGroup->getGuarded())->toBe(['source', 'description', ...array_diff($managed, ['source'])]);

    foreach ($managed as $sensitive) {
        expect($group->isFillable($sensitive))->toBeFalse()
            ->and($extendedGroup->isFillable($sensitive))->toBeFalse();
    }

    $member = SpatieUser::query()->findOrFail(1);
    $role = perimeterFixtureRole('editor');
    $group->members()->attach($member, ['source' => 'fixture', 'granted_by' => 1, 'starts_at' => '2026-01-02 04:00:00', 'expires_at' => '2026-12-01 04:00:00']);
    $group->roles()->attach($role);

    $group = $group->fresh();
    $loaded = $group->members()->sole();
    expect(Str::isUuid($group->public_id))->toBeTrue()->and($group->getRouteKeyName())->toBe('public_id')
        ->and($group->getRouteKey())->toBe($group->public_id)->and($group->is_instance)->toBeFalse()
        ->and($group->metadata)->toBe(['managed' => true])->and($loaded->getKey())->toBe(1)
        ->and($loaded->pivot->source)->toBe('fixture')->and($loaded->pivot->granted_by)->toBe(1)
        ->and($loaded->pivot->starts_at)->toBe('2026-01-02 04:00:00')
        ->and($loaded->pivot->expires_at)->toBe('2026-12-01 04:00:00')
        ->and($loaded->pivot->created_at)->not->toBeNull()->and($loaded->pivot->updated_at)->not->toBeNull()
        ->and($group->roles()->sole()->getKey())->toBe($role)->and($group->roles()->sole()->pivot->updated_at)->not->toBeNull();
    config()->set('permission.models.role', stdClass::class);
    expect(fn () => $group->roles())->toThrow(LogicException::class, 'The configured Access role model is invalid.');
});

it('lists groups only in the selected organisation or installation boundary', function (): void {
    $organisationGroup = perimeterUserGroup();
    $installationGroup = perimeterUserGroup(null);
    $instanceGroup = perimeterUserGroup(null, isInstance: true);
    perimeterUserGroup(PERIMETER_SIBLING);
    perimeterUserGroup()->delete();

    expect(UserGroup::query()->forOrganisation(PERIMETER_ORGANISATION)->sole()->is($organisationGroup))->toBeTrue()
        ->and(UserGroup::query()->forOrganisation(null)->orderBy('id')->pluck('id')->all())->toBe([$installationGroup->id, $instanceGroup->id]);
});

it('checks group authority again for enrollment, role sync and restoration', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    config()->set('access.resource_grants.enabled', true);
    $group = perimeterUserGroup();
    $member = SpatieUser::query()->findOrFail(1);
    $role = perimeterFixtureRole('editor');
    $start = new DateTimeImmutable('2026-04-04 10:00:00 +04:00');
    $end = new DateTimeImmutable('2026-04-08 10:00:00 +04:00');
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->once()->withArgs(
        static fn (UserGroup $stored, string $operation, $subject, array $roles, $startsAt, $expiresAt): bool => $stored->is($group) && $operation === 'group-membership' && $subject === $member && $roles === [] && $startsAt === $start && $expiresAt === $end,
    );
    $delegation->shouldReceive('assertGroupChange')->once()->with(Mockery::type(UserGroup::class), 'group-role-sync', null, [$role], null, null);
    $delegation->shouldReceive('assertGroupChange')->once()->with(Mockery::type(UserGroup::class), 'group-restore', null, [], null, null)
        ->andThrow(new LogicException('Delegation was revoked.'));
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);

    expect(fn () => $action->addMember($group, $member, $end, $end, isProvisioning: true))->toThrow(LogicException::class, 'nonempty window')
        ->and(fn () => $action->addMember($group, new SpatieUser, isProvisioning: true))->toThrow(LogicException::class, 'persisted user')
        ->and(fn () => $action->delete(perimeterUserGroup(PERIMETER_SIBLING)))->toThrow(LogicException::class, 'outside the authorized boundary');
    $action->addMember($group, $member, $start, $end, isProvisioning: true);
    $action->syncRoles($group, [$role], isProvisioning: true);
    $membership = $group->members()->sole()->pivot;
    expect($membership->starts_at)->toBe('2026-04-04 06:00:00')->and($membership->expires_at)->toBe('2026-04-08 06:00:00')
        ->and($group->roles()->sole()->getKey())->toBe($role);
    $action->delete($group);
    expect(UserGroup::query()->find($group->id))->toBeNull()
        ->and(fn () => $action->restore($group, isProvisioning: true))->toThrow(LogicException::class, 'Delegation was revoked.')
        ->and(UserGroup::withTrashed()->findOrFail($group->id)->trashed())->toBeTrue();
    $action->removeMember($group, $member);
    expect($group->members()->count())->toBe(0);
    expect(DB::table('perimeter_audit_fixtures')->orderBy('id')->pluck('operation')->all())
        ->toBe(['group-membership', 'group-role-sync', 'group-delete', 'group-member-removal']);
    $audit = collect(app(ResourceGrantGovernanceContract::class)->snapshots)->keyBy('operation');
    expect($audit['group-membership']['before'])->toMatchArray([
        'public_id' => $group->public_id, 'organisation_id' => PERIMETER_ORGANISATION,
        'member_public_id' => PERIMETER_USER, 'membership' => null, 'is_provisioning' => true,
    ])
        ->and($audit['group-membership']['after']['membership'])->toBe(['starts_at' => '2026-04-04 06:00:00', 'expires_at' => '2026-04-08 06:00:00'])
        ->and($audit['group-role-sync']['before']['role_public_ids'])->toBe([])
        ->and($audit['group-role-sync']['after']['role_public_ids'])->toBe([DB::table('roles')->where('id', $role)->value('public_id')])
        ->and($audit['group-delete']['before']['is_deleted'])->toBeFalse()
        ->and($audit['group-delete']['before']['is_provisioning'])->toBeFalse()
        ->and($audit['group-delete']['after']['is_deleted'])->toBeTrue()
        ->and($audit['group-member-removal']['before']['membership']['starts_at'])->toBe('2026-04-04 06:00:00')
        ->and($audit['group-member-removal']['after']['membership'])->toBeNull()
        ->and($audit['group-member-removal']['before']['is_provisioning'])->toBeFalse();
    expect(perimeterEpoch(PERIMETER_ORGANISATION, 'group', $group->id))->toBe(2)
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe(2);
    $action->removeMember($group, $member);
    expect(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe(2);
});

it('syncs group membership and roles together with authorization, audit and invalidation', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    config()->set('access.resource_grants.enabled', true);
    DB::table('users')->insert(['id' => 2, 'name' => 'New group member', 'public_id' => PERIMETER_SIBLING]);
    $group = perimeterUserGroup();
    $role = perimeterFixtureRole('editor');
    $replacementRole = perimeterFixtureRole('reviewer');
    $governance = app(ResourceGrantGovernanceContract::class);
    $governance->grantor = 1;
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->with(Mockery::type(UserGroup::class), 'group-role-sync', null, [$role], null, null)->once();
    $delegation->shouldReceive('assertGroupChange')->with(Mockery::type(UserGroup::class), 'group-role-sync', null, [$replacementRole], null, null)->twice();
    $delegation->shouldReceive('assertGroupChange')->withArgs(
        static fn (UserGroup $stored, string $operation, SpatieUser $member): bool => $stored->is($group) && $operation === 'group-membership' && $member->getKey() === 1,
    )->once();
    $delegation->shouldReceive('assertGroupChange')->withArgs(
        static fn (UserGroup $stored, string $operation, SpatieUser $member): bool => $stored->is($group) && $operation === 'group-membership' && $member->getKey() === 2,
    )->twice();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);

    $action->syncMembershipAndRoles($group, [1, 1], [$role]);
    expect($group->members()->sole()->getKey())->toBe(1)
        ->and($group->roles()->sole()->getKey())->toBe($role)
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe(1);

    $governance->shouldRefuse = true;
    expect(fn () => $action->syncMembershipAndRoles($group, [2], [$replacementRole]))
        ->toThrow(RuntimeException::class, 'fixture mirror is unavailable')
        ->and($group->members()->sole()->getKey())->toBe(1)
        ->and($group->roles()->sole()->getKey())->toBe($role);

    $governance->shouldRefuse = false;
    $action->syncMembershipAndRoles($group, [2], [$replacementRole]);
    $audits = collect($governance->snapshots)->where('operation', 'group-member-removal')->values();
    expect($group->members()->sole()->getKey())->toBe(2)
        ->and($group->roles()->sole()->getKey())->toBe($replacementRole)
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe(2)
        ->and($governance->authorizations)->toContain('group-role-sync', 'group-membership', 'group-member-removal')
        ->and($audits)->toHaveCount(1)
        ->and($audits[0]['before'])->toMatchArray(['is_provisioning' => false, 'member_public_id' => PERIMETER_USER])
        ->and($audits[0]['after'])->toMatchArray(['is_provisioning' => false, 'membership' => null]);
});

it('accepts only canonical member keys in a combined sync and stores the users it checked', function (mixed $memberKey): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    config()->set('access.resource_grants.enabled', true);
    DB::table('users')->insert([['id' => 2, 'name' => 'Checked member'], ['id' => 3, 'name' => 'Other member']]);
    $group = perimeterUserGroup();
    $role = perimeterFixtureRole('editor');
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->byDefault();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);

    expect(fn () => $action->syncMembershipAndRoles($group, [$memberKey], [$role]))->toThrow(LogicException::class)
        ->and($group->members()->count())->toBe(0);

    $action->syncMembershipAndRoles($group, ['2'], [$role]);
    expect($group->members()->pluck('users.id')->all())->toBe([2]);
})->with([
    'decimal string' => ['2.9'],
    'leading zero' => ['02'],
    'padded' => [' 2'],
    'trailing newline' => ["2\n"],
    'signed' => ['+2'],
    'exponent' => ['2e0'],
    'float' => [2.0],
    'boolean' => [true],
    'empty string' => [''],
    'zero' => [0],
    'negative' => [-2],
    'null' => [null],
]);

it('refuses a combined sync when the loaded users differ from the requested keys', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    config()->set('access.resource_grants.enabled', true);
    DB::table('users')->insert([['id' => 2, 'name' => 'Joined twice'], ['id' => 3, 'name' => 'Not joined']]);
    Schema::create('perimeter_user_tags', static function (Blueprint $table): void {
        $table->foreignId('user_id');
    });
    DB::table('perimeter_user_tags')->insert([['user_id' => 2], ['user_id' => 2]]);
    $group = perimeterUserGroup();
    $role = perimeterFixtureRole('editor');
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->byDefault();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    // A product scope that joins a one-to-many relation returns user 2 twice and hides user 3.
    SpatieUser::addGlobalScope('tagged', static fn ($query) => $query->join('perimeter_user_tags', 'perimeter_user_tags.user_id', '=', 'users.id'));

    try {
        expect(fn () => app(WriteResourceGroupAction::class)->syncMembershipAndRoles($group, [2, 3], [$role]))
            ->toThrow(LogicException::class, 'persisted user')
            ->and($group->members()->count())->toBe(0);

        // All requested users are present, but one of them comes back twice.
        expect(fn () => app(WriteResourceGroupAction::class)->syncMembershipAndRoles($group, [2], [$role]))
            ->toThrow(LogicException::class, 'persisted user')
            ->and($group->members()->withoutGlobalScopes()->count())->toBe(0)
            ->and(collect(app(ResourceGrantGovernanceContract::class)->snapshots)->where('operation', 'group-membership'))->toHaveCount(0);
    } finally {
        SpatieUser::clearBootedModels();
    }
});

/** A users model with text keys, where `1` and `01` are different users. */
final class PerimeterTextKeyUser extends LaravelUser
{
    protected $table = 'perimeter_text_users';

    protected $keyType = 'string';

    public $incrementing = false;

    public $timestamps = false;
}

it('compares string member keys exactly, whatever order the database returns them in', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    Schema::create('perimeter_text_users', static function (Blueprint $table): void {
        $table->string('id')->primary();
    });
    DB::table('perimeter_text_users')->insert([['id' => '01'], ['id' => '1']]);
    config()->set('auth.providers.users.model', PerimeterTextKeyUser::class);
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    $action = app(WriteResourceGroupAction::class);
    $changes = Closure::bind(fn (array $keys): array => $this->membershipChanges(perimeterUserGroup(), [], $keys), $action, WriteResourceGroupAction::class);

    [$enrolled] = $changes(['1', '01']);

    expect(array_map(static fn (Model $member): mixed => $member->getKey(), $enrolled))->toEqualCanonicalizing(['01', '1'])
        ->and(fn () => $changes(['1', '001']))->toThrow(LogicException::class, 'persisted user');
});

it('replaces a text-keyed member with a key that differs only as a string', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    config()->set('access.resource_grants.enabled', true);
    Schema::create('perimeter_text_users', static function (Blueprint $table): void {
        $table->string('id')->primary();
    });
    DB::table('perimeter_text_users')->insert([['id' => '01'], ['id' => '1']]);
    // A product with text user keys stores them as text in the pivot as well.
    Schema::drop('user_group_user');
    Schema::create('user_group_user', static function (Blueprint $table): void {
        $table->foreignId('user_group_id');
        $table->string('user_id');
        $table->dateTime('starts_at')->nullable();
        $table->dateTime('expires_at')->nullable();
        $table->string('source', 96)->nullable();
        $table->foreignId('granted_by')->nullable();
        $table->datetimes();
        $table->primary(['user_group_id', 'user_id']);
    });
    config()->set('auth.providers.users.model', PerimeterTextKeyUser::class);
    $group = perimeterUserGroup();
    $role = perimeterFixtureRole('editor');
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->byDefault();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);
    $pivotKeys = static fn (): array => DB::table('user_group_user')->where('user_group_id', $group->id)->pluck('user_id')->all();

    $action->syncMembershipAndRoles($group, ['01'], [$role]);
    expect($pivotKeys())->toBe(['01']);

    $action->syncMembershipAndRoles($group, ['1'], [$role]);
    expect($pivotKeys())->toBe(['1']);
});

it('proves a new member of a combined sync with the new role set', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    config()->set('access.resource_grants.enabled', true);
    DB::table('users')->insert(['id' => 2, 'name' => 'New group member']);
    $group = perimeterUserGroup();
    $oldRole = perimeterFixtureRole('editor');
    $newRole = perimeterFixtureRole('reviewer');
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $setup = Mockery::mock(ResourceRoleDelegationContract::class);
    $setup->shouldReceive('assertGroupChange')->byDefault();
    $this->app->instance(ResourceRoleDelegationContract::class, $setup);
    app(WriteResourceGroupAction::class)->syncMembershipAndRoles($group, [1], [$oldRole]);
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->with(Mockery::type(UserGroup::class), 'group-role-sync', null, [$newRole], null, null)->once();
    $delegation->shouldReceive('assertGroupChange')->withArgs(
        static fn (UserGroup $stored, string $operation, SpatieUser $member, array $roleIds): bool => $operation === 'group-membership' && $member->getKey() === 2 && $roleIds === [$newRole],
    )->once();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);

    app(WriteResourceGroupAction::class)->syncMembershipAndRoles($group, [1, 2], [$newRole]);

    expect($group->members()->pluck('users.id')->sort()->values()->all())->toBe([1, 2])
        ->and($group->roles()->sole()->getKey())->toBe($newRole);
});

it('syncs instance group assignments without dropping the last administrator or mixing exclusive roles', function (): void {
    $administrator = SpatieUser::query()->findOrFail(1);
    DB::table('users')->insert(['id' => 2, 'name' => 'Organisation reader']);
    configurePerimeterRoleContext(null, $administrator);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->byDefault();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $role = perimeterFixtureRole('super-admin', null);
    $group = perimeterUserGroup(null, true);
    $group->members()->attach($administrator);
    $group->roles()->attach($role);
    $action = app(WriteResourceGroupAction::class);

    expect(fn () => $action->syncMembershipAndRoles($group, [], [$role]))
        ->toThrow(LogicException::class, 'last active super-admin')
        ->and($group->members()->sole()->getKey())->toBe(1)
        ->and(perimeterEpoch(null, 'instance-member', 1))->toBe(0);

    $reader = perimeterFixtureRole('reader');
    DB::table('model_has_roles')->insert(['role_id' => $reader, 'model_id' => 2,
        'model_type' => $administrator->getMorphClass(), 'organisation_id' => PERIMETER_ORGANISATION]);
    expect(fn () => $action->syncMembershipAndRoles($group, [1, 2], [$role]))
        ->toThrow(ExclusiveSuperAdminException::class)
        ->and($group->members()->sole()->getKey())->toBe(1)
        ->and(perimeterEpoch(null, 'instance-member', 2))->toBe(0);

    DB::table('model_has_roles')->where('model_id', 2)->delete();
    $action->syncMembershipAndRoles($group, [1, 2], [$role]);
    expect($group->members()->count())->toBe(2)
        ->and(perimeterEpoch(null, 'instance-member', 2))->toBe(1)
        ->and(perimeterEpoch(null, 'instance-member', 1))->toBe(0)
        ->and(DB::table('perimeter_audit_fixtures')->orderBy('id')->pluck('operation')->all())->toBe(['group-role-sync', 'group-membership']);
});

it('rejects a new group member model that cannot authenticate', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    $group = perimeterUserGroup();
    $unexpected = new class extends Model
    {
        protected $table = 'users';
    };
    config()->set('auth.providers.users.model', $unexpected::class);
    expect(fn () => app(WriteResourceGroupAction::class)->syncMembershipAndRoles($group, [1], []))
        ->toThrow(LogicException::class, 'unrecognized member model');
});

it('rejects a current group member model that hides its persisted key', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    $group = perimeterUserGroup();
    $group->members()->attach(1);
    $unkeyed = new class extends SpatieUser
    {
        public function getKey(): null
        {
            return null;
        }
    };
    config()->set('auth.providers.users.model', $unkeyed::class);
    expect(fn () => app(WriteResourceGroupAction::class)->syncMembershipAndRoles($group, [], []))
        ->toThrow(LogicException::class, 'persisted user')
        ->and(DB::table('user_group_user')->where('user_group_id', $group->id)->count())->toBe(1);
});

it('authorizes and invalidates removal of a scope-hidden group member', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->once();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $group = perimeterUserGroup();
    $group->members()->attach(1);
    $scopedUser = new class extends SpatieUser {};
    $scopedUser::addGlobalScope('hide-fixture-user', static fn (Builder $query) => $query->where('users.id', '<>', 1));
    config()->set('auth.providers.users.model', $scopedUser::class);

    expect($group->members()->get())->toBeEmpty();
    app(WriteResourceGroupAction::class)->syncMembershipAndRoles($group, [], []);

    expect(DB::table('user_group_user')->where('user_group_id', $group->id)->exists())->toBeFalse()
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe(1)
        ->and(app(ResourceGrantGovernanceContract::class)->authorizations)->toContain('group-member-removal');
});

it('checks containment and each new member before syncing either assignment set', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    DB::table('users')->insert([['id' => 2, 'name' => 'Allowed member'], ['id' => 3, 'name' => 'Refused member']]);
    $group = perimeterUserGroup();
    $writer = app(WriteResourceGrantAction::class);
    $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Group, 'subject' => $group->public_id]), isProvisioning: true);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->with(Mockery::type(UserGroup::class), 'group-role-sync', null, [], null, null)->twice();
    $delegation->shouldReceive('assertGroupChange')->withArgs(
        static fn (UserGroup $stored, string $operation, SpatieUser $member): bool => $stored->is($group) && $operation === 'group-membership' && $member->getKey() === 2,
    )->once();
    $delegation->shouldReceive('assertGroupChange')->withArgs(
        static fn (UserGroup $stored, string $operation, SpatieUser $member): bool => $stored->is($group) && $operation === 'group-membership' && $member->getKey() === 3,
    )->once()->andThrow(new LogicException('Second member is outside the product policy.'));
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);

    expect(fn () => $action->syncMembershipAndRoles($group, [2], []))
        ->toThrow(LogicException::class, 'exceeds the grantor’s live delegable resource authority');
    createPerimeterGrant();
    expect(fn () => $action->syncMembershipAndRoles($group, [2, 3], []))
        ->toThrow(LogicException::class, 'Second member is outside the product policy.')
        ->and($group->members()->count())->toBe(0);
});

it('rejects malformed or unavailable compound group assignments', function (array $memberKeys, array $roleKeys, string $error): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $group = perimeterUserGroup();

    expect(fn () => app(WriteResourceGroupAction::class)->syncMembershipAndRoles($group, $memberKeys, $roleKeys))->toThrow(LogicException::class, $error);
})->with([
    'associative members' => [[1 => 2], [], 'lists of persisted'],
    'associative roles' => [[], [1 => 2], 'lists of persisted'],
    'invalid member key' => [[true], [], 'lists of persisted'],
    'invalid role key' => [[], ['1'], 'lists of persisted'],
    'missing user' => [[999], [], 'persisted user'],
]);

it('keeps group grant retirement and audited deletion atomic', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $group = perimeterUserGroup();
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Group, $group->public_id, PERIMETER_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow,
    ), isProvisioning: true);
    $action = app(WriteResourceGroupAction::class);
    app(ResourceGrantGovernanceContract::class)->shouldRefuse = true;
    expect(fn () => $action->forceDelete($group))->toThrow(RuntimeException::class, 'The fixture mirror is unavailable.')
        ->and(DB::table('resource_grants')->count())->toBe(1)
        ->and(UserGroup::query()->count())->toBe(1);
    app(ResourceGrantGovernanceContract::class)->shouldRefuse = false;
    $priorVersion = (int) DB::table('access_locks')->where('name', 'super_admin')->value('version');
    $chunks = [];
    DB::listen(static function ($query) use (&$chunks): void {
        if (str_starts_with($query->sql, 'select') && str_contains($query->sql, 'resource_grants') && str_contains($query->sql, 'limit')) {
            preg_match('/\blimit\s+(\d+)/', $query->sql, $matches);
            $chunks[] = (int) ($matches[1] ?? 0);
        }
    });
    $action->forceDelete($group);
    $audit = collect(app(ResourceGrantGovernanceContract::class)->snapshots)->keyBy('operation');
    expect(DB::table('resource_grants')->count())->toBe(0)
        ->and(DB::table('perimeter_audit_fixtures')->orderBy('id')->pluck('operation')->all())->toBe(['create', 'group-grant-removal', 'group-force-delete'])
        ->and(UserGroup::withTrashed()->count())->toBe(0)
        ->and($audit['group-force-delete']['before']['is_provisioning'])->toBeFalse()
        ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($priorVersion + 1)
        ->and($chunks)->toBe([100]);
});

it('preserves the last instance administrator and checks the existing members of a privileged group', function (): void {
    $administrator = SpatieUser::query()->findOrFail(1);
    DB::table('users')->insert(['id' => 2, 'name' => 'Fixture member']);
    $member = SpatieUser::query()->findOrFail(2);
    configurePerimeterRoleContext(null, $administrator);
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->once();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $role = perimeterFixtureRole('super-admin', null);
    $instance = perimeterUserGroup(null, true);
    $instance->members()->attach($administrator);
    $instance->roles()->attach($role);
    $action = app(WriteResourceGroupAction::class);
    expect(fn () => $action->delete($instance))->toThrow(LogicException::class, 'last active super-admin')
        ->and($instance->fresh()->trashed())->toBeFalse();

    $emptyInstance = perimeterUserGroup(null, true);
    $action->delete($emptyInstance);
    expect(UserGroup::withTrashed()->findOrFail($emptyInstance->id)->trashed())->toBeTrue();

    $mixed = perimeterUserGroup(null, true);
    $mixed->members()->attach($member);
    $reader = perimeterFixtureRole('reader');
    DB::table('model_has_roles')->insert(['role_id' => $reader, 'model_id' => $member->id,
        'model_type' => $member->getMorphClass(), 'organisation_id' => PERIMETER_ORGANISATION]);
    expect(fn () => $action->syncRoles($mixed, [$role], isProvisioning: true))->toThrow(ExclusiveSuperAdminException::class)
        ->and($mixed->roles()->count())->toBe(0);

    $action->removeMember($mixed, $member);
    $action->removeMember($mixed, $member);
    expect($mixed->members()->count())->toBe(0)
        ->and(perimeterEpoch(null, 'instance-member', $member->id))->toBe(1)
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'instance-member', $member->id))->toBe(0);

    $this->app->instance(ActorResolverContract::class, Mockery::mock(ActorResolverContract::class, ['current' => new ActorContextData(ActorKindEnum::WebSession, $member)]));
    expect(fn () => app(WriteResourceGroupAction::class)->delete($instance))->toThrow(LogicException::class, 'outside the authorized boundary');
});

it('refuses unrecognized group member models and permits one-sided membership windows', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->once();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $group = perimeterUserGroup();
    $member = SpatieUser::query()->findOrFail(1);
    $action = app(WriteResourceGroupAction::class);
    $end = new DateTimeImmutable('2099-01-01 UTC');
    $action->addMember($group, $member, expiresAt: $end, isProvisioning: true);
    expect($group->members()->sole()->pivot->starts_at)->toBeNull()
        ->and($group->members()->sole()->pivot->expires_at)->toBe('2099-01-01 00:00:00');
    $unexpected = new class extends Model
    {
        protected $table = 'users';
    };
    config()->set('auth.providers.users.model', $unexpected::class);
    expect(fn () => $action->delete($group))->toThrow(LogicException::class, 'unrecognized member model')
        ->and($group->fresh()->trashed())->toBeFalse();
});

it('keeps raw Spatie role pivots outside guarded transaction ownership', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    config()->set('auth.providers.users.model', PerimeterRoleFixtureUser::class);
    $user = PerimeterRoleFixtureUser::query()->findOrFail(1);
    $otherObject = PerimeterRoleFixtureUser::query()->findOrFail(1);
    $role = perimeterFixtureRole('editor');
    $original = perimeterFixtureRole('starter');
    DB::table('model_has_roles')->insert(['role_id' => $original, 'model_id' => 1,
        'model_type' => $user->getMorphClass(), 'organisation_id' => PERIMETER_ORGANISATION]);
    $guard = app(ResourceRoleWriteContextService::class);

    foreach (['assignRole', 'syncRoles', 'removeRole'] as $operation) {
        expect(fn () => $user->{$operation}($role))->toThrow(LogicException::class, 'Use the guarded Access role action');
        expect(DB::table('model_has_roles')->pluck('role_id')->all())->toBe([$original]);
    }

    // With events disabled Spatie detaches before invoking assignRole.
    config()->set('permission.events_enabled', false);
    // Spatie 8.6.7 rolls that detach back, so the pivots alone cannot prove the refusal came first.
    DB::flushQueryLog();
    DB::enableQueryLog();
    expect(fn () => $user->syncRoles([]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(DB::getQueryLog())->toBe([])
        ->and(DB::table('model_has_roles')->pluck('role_id')->all())->toBe([$original]);
    DB::disableQueryLog();
    config()->set('permission.events_enabled', true);

    expect(fn () => $guard->run($user, static fn () => null))->toThrow(LogicException::class, 'Role mutation needs its guarded transaction.');
    DB::transaction(static function () use ($guard, $user, $otherObject, $role): void {
        $guard->run($user, static function () use ($guard, $user, $otherObject, $role): void {
            expect(fn () => $guard->run($user, static fn () => null))->toThrow(LogicException::class)
                ->and(fn () => $otherObject->assignRole($role))->toThrow(LogicException::class)
                ->and($user->assignRole($role))->toBe($user)
                ->and($user->removeRole($role))->toBe($user);
        });
        expect(fn () => $guard->run($user, static fn () => throw new RuntimeException('aborted')))
            ->toThrow(RuntimeException::class, 'aborted')
            ->and(fn () => $user->syncRoles([]))->toThrow(LogicException::class);
    });

    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertRoleChange')->once()->with($user, [$role], PERIMETER_ORGANISATION);
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(SyncResourceRolesAction::class);
    $unguardedUser = new class extends LaravelUser
    {
        protected $table = 'users';
    };
    $unguardedUser = $unguardedUser->newQuery()->whereKey(1)->sole();
    expect(fn () => $action->execute($user, [$role], PERIMETER_SIBLING, isProvisioning: true))->toThrow(LogicException::class, 'exact team')
        ->and(fn () => $action->execute(new PerimeterRoleFixtureUser, [$role], PERIMETER_ORGANISATION, isProvisioning: true))->toThrow(LogicException::class, 'persisted guarded subject')
        ->and(fn () => $action->execute($unguardedUser, [$role], PERIMETER_ORGANISATION, isProvisioning: true))->toThrow(LogicException::class, 'persisted guarded subject')
        ->and(fn () => $action->execute(SpatieUser::query()->findOrFail(1), [$role], PERIMETER_ORGANISATION, isProvisioning: true))->toThrow(LogicException::class, 'persisted guarded subject');
    $action->execute($user, [$role], PERIMETER_ORGANISATION, isProvisioning: true);
    expect($user->getRoleNames()->all())->toBe(['editor'])
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe(1)
        ->and(DB::table('perimeter_audit_fixtures')->pluck('operation')->all())->toBe(['role-sync']);
    $audit = app(ResourceGrantGovernanceContract::class)->snapshots[0];
    expect($audit['before'])->toMatchArray(['subject_public_id' => PERIMETER_USER, 'organisation_id' => PERIMETER_ORGANISATION,
        'role_public_ids' => [DB::table('roles')->where('id', $original)->value('public_id')], 'is_provisioning' => true])
        ->and($audit['after'])->toMatchArray(['subject_public_id' => PERIMETER_USER, 'organisation_id' => PERIMETER_ORGANISATION,
            'role_public_ids' => [DB::table('roles')->where('id', $role)->value('public_id')], 'is_provisioning' => true]);
});

it('drops role writer authority when the guarded transaction ends before the callback', function (): void {
    $guard = app(ResourceRoleWriteContextService::class);
    $user = PerimeterRoleFixtureUser::query()->findOrFail(1);
    DB::beginTransaction();

    try {
        $guard->run($user, static function () use ($guard, $user): void {
            $guard->assertHeld($user);
            DB::commit();
            expect(fn () => $guard->assertHeld($user))->toThrow(LogicException::class, 'Use the guarded Access role action');
        });
    } finally {
        if (DB::transactionLevel() > 0) {
            DB::rollBack();
        }
    }
});

it('requires a polymorphic Spatie role relation even on a model using the write guard', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $misconfigured = new class extends LaravelUser
    {
        use GuardsResourceRoleWritesTrait;

        protected $table = 'users';

        public function roles(): BelongsToMany
        {
            return $this->belongsToMany(Role::class, 'model_has_roles', 'model_id', 'role_id');
        }
    };
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldNotReceive('assertRoleChange');
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $user = $misconfigured->newQuery()->whereKey(1)->sole();

    expect(fn () => app(SyncResourceRolesAction::class)->execute($user, [], PERIMETER_ORGANISATION, isProvisioning: true))
        ->toThrow(LogicException::class, 'A guarded resource role requires the Spatie role relation.');
});

it('enforces live package delegation even when the product governance hook approves every change', function (): void {
    $governance = app(ResourceGrantGovernanceContract::class);
    $writer = app(WriteResourceGrantAction::class);
    $group = perimeterUserGroup();
    $limits = ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]];
    $target = ['subjectKind' => GrantSubjectEnum::Group, 'subject' => $group->public_id];
    expect(fn () => $writer->create(proposedPerimeterGrant($target)))->toThrow(LogicException::class, 'authenticated human grantor');
    $governance->grantor = 1;
    expect(fn () => $writer->create(proposedPerimeterGrant($target)))->toThrow(LogicException::class, 'exceeds the grantor’s live delegable resource authority');
    $authority = createPerimeterGrant($limits);
    expect($governance->authorizations)->toContain('provision-create');
    $boundedGrant = proposedPerimeterGrant([...$target, 'constraints' => $limits]);
    expect(fn () => $writer->create(proposedPerimeterGrant($target)))->toThrow(LogicException::class, 'exceeds the grantor’s live delegable resource authority')
        ->and($writer->create($boundedGrant))->not->toBeNull()
        ->and($governance->delegationChecks)->toBe([$boundedGrant])
        ->and($governance->authorizations)->toBe(['create', 'create', 'provision-create', 'create', 'create']);
    createPerimeterGrant($limits, action: 'export');
    expect(fn () => $writer->create(proposedPerimeterGrant([...$target, 'constraints' => $limits, 'actionKey' => 'reader', 'bundleVersion' => 1])))
        ->toThrow(LogicException::class, 'exceeds the grantor’s live delegable resource authority');
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING, true, true);
    expect(fn () => $writer->create(proposedPerimeterGrant([...$target, 'constraints' => $limits])))
        ->toThrow(LogicException::class, 'verified actor cannot delegate');
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web');
    $writer->revoke($authority, PERIMETER_ORGANISATION, 'revoked');
    expect(fn () => $writer->create(proposedPerimeterGrant([...$target, 'constraints' => $limits])))
        ->toThrow(LogicException::class, 'exceeds the grantor’s live delegable resource authority');
});

it('denies narrow admin self-enrollment and restoration into a wider group and permits covered membership', function (): void {
    $member = SpatieUser::query()->findOrFail(1);
    configurePerimeterRoleContext(PERIMETER_ORGANISATION, $member);
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->twice();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $broad = perimeterUserGroup();
    $narrow = perimeterUserGroup();
    $writer = app(WriteResourceGrantAction::class);
    $limits = ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]];
    createPerimeterGrant($limits);
    $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Group, 'subject' => $broad->public_id]), isProvisioning: true);
    $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Group, 'subject' => $narrow->public_id, 'constraints' => $limits]), isProvisioning: true);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $groups = app(WriteResourceGroupAction::class);
    expect(fn () => $groups->addMember($broad, $member))->toThrow(LogicException::class, 'exceeds the grantor’s live delegable resource authority')
        ->and($broad->members()->count())->toBe(0);
    $groups->addMember($narrow, $member);
    expect($narrow->members()->count())->toBe(1);
    $groups->delete($narrow);
    $groups->restore($narrow);
    expect($narrow->fresh()->trashed())->toBeFalse();

    // The operator cannot regain an old grant by restoring its group.
    $broad->members()->attach($member);
    $groups->delete($broad);
    expect(fn () => $groups->restore($broad))->toThrow(LogicException::class, 'exceeds the grantor’s live delegable resource authority')
        ->and(UserGroup::withTrashed()->findOrFail($broad->id)->trashed())->toBeTrue();
});

it('cannot delegate with stale, malformed or differently authenticated authority', function (?PerimeterActorData $actor, int $grantor, string $message): void {
    createPerimeterGrant();
    app(ResourceGrantGovernanceContract::class)->grantor = $grantor;
    app(PerimeterActorResolverContract::class)->actor = $actor;
    expect(fn () => app(WriteResourceGrantAction::class)->create(proposedPerimeterGrant()))->toThrow(LogicException::class, $message)
        ->and(DB::table('resource_grants')->count())->toBe(1);
})->with([
    'anonymous actor' => [null, 1, 'verified actor cannot delegate'],
    'wrong tenant' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_SIBLING, 'web'), 1, 'verified actor cannot delegate'],
    'malformed principal' => [new PerimeterActorData('unknown', PERIMETER_ORGANISATION, 'web'), 1, 'verified actor cannot delegate'],
    'missing principal' => [new PerimeterActorData(PERIMETER_PRODUCT, PERIMETER_ORGANISATION, 'web'), 1, 'authenticated human principal'],
    'delegated actor' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', isDelegated: true), 1, 'verified actor cannot delegate'],
    'implied ceiling' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING), 1, 'verified actor cannot delegate'],
    'mismatched human' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web'), 2, 'authenticated human principal'],
]);

it('requires a current natural person and a contained complete predicate inside a guarded write', function (): void {
    $delegation = app(ResourceDelegationService::class);
    createPerimeterGrant();
    expect(fn () => $delegation->assertGrant(DB::connection(), proposedPerimeterGrant(), 1))
        ->toThrow(LogicException::class, 'guarded write transaction');
    DB::transaction(static function () use ($delegation): void {
        expect(fn () => $delegation->assertGrant(DB::connection(), proposedPerimeterGrant(), null))
            ->toThrow(LogicException::class, 'authenticated grantor')
            ->and(fn () => $delegation->assertGrant(DB::connection(), proposedPerimeterGrant(['resourceType' => 'missing']), 1))
            ->toThrow(LogicException::class, 'requires approved resource provisioning')
            ->and(fn () => $delegation->assertGrant(DB::connection(), proposedPerimeterGrant(['bundleVersion' => 999]), 1))
            ->toThrow(LogicException::class, 'requires approved resource provisioning');
        DB::table('users')->insert(['id' => 2, 'name' => 'Fixture owner']);
        DB::table('principals')->insert([
            'id' => PERIMETER_PRODUCT, 'type' => 'user', 'user_id' => 2,
            'organisation_id' => PERIMETER_ORGANISATION, 'name' => 'Fixture owner',
        ]);
        DB::table('principals')->where('id', PERIMETER_PERSON)->update(['owner_principal_id' => PERIMETER_PRODUCT]);
        expect(fn () => $delegation->assertGrant(DB::connection(), proposedPerimeterGrant(), 1))
            ->toThrow(LogicException::class, 'requires the current authenticated human principal');
        DB::table('resource_grant_registry')->update(['revision' => 2]);
        expect(fn () => $delegation->assertGrant(DB::connection(), proposedPerimeterGrant(), 1))
            ->toThrow(LogicException::class, 'requires approved resource provisioning');
    });
});

it('refuses scheduled, corrupt, reserved and revoked rows as delegable authority', function (): void {
    $writer = app(WriteResourceGrantAction::class);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $limits = ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]];
    $grant = proposedPerimeterGrant(['constraints' => $limits]);
    $identity = $writer->create(proposedPerimeterGrant(['constraints' => $limits, 'startsAt' => new DateTimeImmutable('2099-01-01 UTC')]), isProvisioning: true);
    $authority = DB::table('resource_grants')->where('public_id', $identity);
    $cannotProve = 'exceeds the grantor’s live delegable resource authority';
    expect(fn () => $writer->create($grant))->toThrow(LogicException::class, $cannotProve);
    $authority->update(['starts_at' => null, 'expires_at' => '2000-01-01 00:00:00']);
    expect(fn () => $writer->create($grant))->toThrow(LogicException::class, $cannotProve);
    $authority->update(['expires_at' => null, 'effect' => 'deny']);
    $currentGrant = createPerimeterGrant($limits);
    expect(fn () => $writer->create($grant))->toThrow(LogicException::class, $cannotProve);
    $authority->update(['effect' => 'future-effect-value']);
    expect(fn () => $writer->create($grant))->toThrow(LogicException::class, $cannotProve);
    $authority->update(['effect' => 'allow', 'constraints' => '{}']);
    expect(fn () => $writer->create($grant))->toThrow(LogicException::class, 'does not match its indexed terms');
    $authority->update(['constraints' => '[]']);
    expect(fn () => $writer->create($grant))->toThrow(LogicException::class, 'stored delegation predicate is invalid');
    $authority->update(['constraints' => '{"0":{}}']);
    expect(fn () => $writer->create($grant))->toThrow(LogicException::class, 'delegation constraint name is invalid');
    $writer->revoke($currentGrant, PERIMETER_ORGANISATION, 'revoked');
    $authority->update(['constraints' => json_encode($limits, JSON_THROW_ON_ERROR), 'term_count' => 5]);
    expect(fn () => $writer->create($grant))->toThrow(LogicException::class, $cannotProve);
    DB::table('resource_grant_terms')->where('grant_id', $authority->value('id'))->delete();
    $authority->update(['term_count' => 0]);
    expect(fn () => $writer->create($grant))->toThrow(LogicException::class, $cannotProve);
    $currentGrant = createPerimeterGrant($limits);
    DB::table('resource_grants')->where('public_id', $currentGrant)
        ->update(['constraints' => ' '.json_encode($limits, JSON_THROW_ON_ERROR)]);
    expect($writer->create($grant))->not->toBeNull();
});

it('delegates an exact live bundle reference without substituting version one', function (): void {
    $writer = app(WriteResourceGrantAction::class);
    $bundle = proposedPerimeterGrant(['actionKey' => 'exporter', 'bundleVersion' => 2]);
    $writer->create($bundle, isProvisioning: true);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    expect($writer->create($bundle))->not->toBeNull()
        ->and(DB::table('resource_grants')->where('action_version', 2)->count())->toBe(2);
});

it('checks new direct and group role assignments against the live package perimeter', function (): void {
    $member = SpatieUser::query()->findOrFail(1);
    configurePerimeterRoleContext(PERIMETER_ORGANISATION, $member);
    $group = perimeterUserGroup();
    $broadRole = perimeterFixtureRole('editor');
    $narrowRole = perimeterFixtureRole('reader');
    $limits = ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]];
    createPerimeterGrant($limits);
    $writer = app(WriteResourceGrantAction::class);

    foreach ([$broadRole => [], $narrowRole => $limits] as $role => $constraints) {
        $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Role, 'subject' => perimeterRolePublicId($role), 'constraints' => $constraints]), isProvisioning: true);
    }

    DB::table('users')->insert(['id' => 2, 'name' => 'Role recipient']);
    $guardedUser = PerimeterRoleFixtureUser::query()->findOrFail(2);
    config()->set('auth.providers.users.model', PerimeterRoleFixtureUser::class);
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->twice();
    $delegation->shouldReceive('assertRoleChange')->twice();
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    $groups = app(WriteResourceGroupAction::class);
    $roles = app(SyncResourceRolesAction::class);
    expect(fn () => $groups->syncRoles($group, [$broadRole]))->toThrow(LogicException::class, 'exceeds the grantor')
        ->and(fn () => $roles->execute($guardedUser, [$broadRole], PERIMETER_ORGANISATION))->toThrow(LogicException::class, 'exceeds the grantor');
    $groups->syncRoles($group, [$narrowRole]);
    $roles->execute($guardedUser, [$narrowRole], PERIMETER_ORGANISATION);
    expect($group->roles()->sole()->name)->toBe('reader')->and($guardedUser->getRoleNames()->all())->toBe(['reader']);
    $group->roles()->attach($broadRole);
    DB::table('model_has_roles')->insert(['role_id' => $broadRole, 'model_id' => 2,
        'model_type' => $guardedUser->getMorphClass(), 'organisation_id' => PERIMETER_ORGANISATION]);
    $groups->syncRoles($group, [$broadRole, $narrowRole]);
    $roles->execute($guardedUser, [$broadRole, $narrowRole], PERIMETER_ORGANISATION);
    expect($group->roles()->orderBy('name')->pluck('name')->all())->toBe(['editor', 'reader'])
        ->and($guardedUser->getRoleNames()->sort()->values()->all())->toBe(['editor', 'reader']);
});

it('checks every role and group an enrolled principal can reach in its own boundary', function (): void {
    $actor = SpatieUser::query()->findOrFail(1);
    configurePerimeterRoleContext(PERIMETER_ORGANISATION, $actor);
    DB::table('users')->insert(['id' => 2, 'name' => 'Prospective member']);
    $member = SpatieUser::query()->findOrFail(2);
    $group = perimeterUserGroup();
    $role = perimeterFixtureRole('staff');
    $memberPrincipalId = (string) Str::uuid7();
    DB::table('principals')->insert([
        'id' => $memberPrincipalId, 'organisation_id' => PERIMETER_ORGANISATION,
        'name' => 'Prospective principal', 'type' => 'user', 'user_id' => 2,
    ]);
    $writer = app(WriteResourceGrantAction::class);
    $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Role, 'subject' => perimeterRolePublicId($role)]), isProvisioning: true);
    $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Group, 'subject' => $group->public_id]), isProvisioning: true);
    $pivot = DB::table('model_has_roles');
    $pivot->insert(['role_id' => $role, 'model_id' => 2, 'model_type' => $member->getMorphClass(), 'organisation_id' => PERIMETER_SIBLING]);
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'operator' => 'equals', 'value' => 'support']]);
    $delegation = app(ResourceDelegationService::class);
    DB::transaction(static function () use ($delegation, $member, $group, $pivot, $role, $memberPrincipalId): void {
        $check = static fn () => $delegation->assertMembership(DB::connection(), $member, PERIMETER_ORGANISATION, null, 1);
        $check();
        $pivot->update(['organisation_id' => PERIMETER_ORGANISATION]);
        expect($check)->toThrow(LogicException::class, 'exceeds the grantor');
        $pivot->delete();
        $group->members()->attach($member);
        expect($check)->toThrow(LogicException::class, 'exceeds the grantor');
        $group->members()->detach($member);
        $roleGroup = perimeterUserGroup();
        $roleGroup->roles()->attach($role);
        $roleGroup->members()->attach($member);
        expect($check)->toThrow(LogicException::class, 'exceeds the grantor')
            ->and(fn () => $delegation->assertMembership(DB::connection(), new SpatieUser, PERIMETER_ORGANISATION, null, 1))
            ->toThrow(LogicException::class, 'A persisted user is required');

        $roleGroup->members()->detach($member);
        createPerimeterGrant(subject: $memberPrincipalId);
        $memberPrincipal = Principal::query()->findOrFail($memberPrincipalId);
        expect(fn () => $delegation->assertMembership(DB::connection(), $member, PERIMETER_ORGANISATION, $memberPrincipal, 1))
            ->toThrow(LogicException::class, 'exceeds the grantor');
    });
});

it('checks prospective audience and existing principal grants before enrollment or reactivation', function (): void {
    config()->set('access.resource_grants.enabled', true);
    DB::table('users')->insert(['id' => 2, 'name' => 'New fixture member']);
    $member = SpatieUser::query()->findOrFail(2);
    $registry = app(ResourceRegistryService::class);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService($registry->types(), audiences: ['fixture.staff']));
    $writer = app(WriteResourceGrantAction::class);
    $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Audience, 'subject' => 'fixture.staff']), isProvisioning: true);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', audiences: ['fixture.staff']);
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeTrue();
    $expectedCalls = Mockery::mock(ResourceRoleDelegationContract::class);
    $expectedCalls->shouldReceive('assertPrincipalActivation')->twice();
    $this->app->instance(ResourceRoleDelegationContract::class, $expectedCalls);
    $directory = app(PrincipalDirectoryContract::class);
    expect(fn () => $directory->forMember($member, PERIMETER_ORGANISATION))->toThrow(LogicException::class, 'exceeds the grantor')
        ->and(DB::table('principals')->where('user_id', 2)->count())->toBe(0);
    $authority = createPerimeterGrant();
    $target = $directory->forMember($member, PERIMETER_ORGANISATION);
    createPerimeterGrant(subject: $target->id);
    $directory->deactivate($target, DeactivationReasonEnum::Offboarded);
    $writer->revoke($authority, PERIMETER_ORGANISATION, 'retired');
    expect(fn () => $directory->forMember($member, PERIMETER_ORGANISATION))->toThrow(LogicException::class, 'exceeds the grantor');
    createPerimeterGrant();
    expect($directory->forMember($member, PERIMETER_ORGANISATION)->deactivated_at)->toBeNull();
});

it('keeps delegated validity inside both the live membership and the grantor principal window', function (): void {
    $start = now('UTC')->toImmutable()->startOfSecond();
    $this->travelTo($start);
    $group = perimeterUserGroup();
    $writer = app(WriteResourceGrantAction::class);
    $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Group, 'subject' => $group->public_id]), isProvisioning: true);
    $group->members()->attach(1, ['expires_at' => $start->addHour()]);
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    expect(fn () => $writer->create(proposedPerimeterGrant()))->toThrow(LogicException::class, 'exceeds the grantor')
        ->and(fn () => $writer->create(proposedPerimeterGrant(['expiresAt' => $start->addHours(2)])))->toThrow(LogicException::class, 'exceeds the grantor');
    $first = $writer->create(proposedPerimeterGrant(['expiresAt' => $start->addHour()]));
    expect($first)->not->toBeNull();
    DB::table('principals')->where('id', PERIMETER_PERSON)->update(['expires_at' => $start->addMinutes(30)]);
    expect(fn () => $writer->create(proposedPerimeterGrant()))->toThrow(LogicException::class, 'cannot outlive its delegating principal')
        ->and(fn () => $writer->create(proposedPerimeterGrant(['expiresAt' => $start->addHour()])))->toThrow(LogicException::class, 'cannot outlive its delegating principal')
        ->and($writer->create(proposedPerimeterGrant(['expiresAt' => $start->addMinutes(30)])))->not->toBeNull();
});

it('requires a current web permission and matching team for every group policy entry point', function (): void {
    $member = SpatieUser::query()->findOrFail(1);
    configurePerimeterRoleContext(PERIMETER_ORGANISATION, $member);
    $group = perimeterUserGroup();
    $sibling = perimeterUserGroup(PERIMETER_SIBLING);
    $permission = DB::table('permissions')->insertGetId(['name' => 'can-show-users', 'guard_name' => 'web']);
    $assignment = ['permission_id' => $permission, 'model_id' => 1, 'model_type' => $member->getMorphClass(), 'organisation_id' => PERIMETER_ORGANISATION];
    DB::table('users')->insert(['id' => 2, 'name' => 'Fixture alternate actor']);
    DB::table('model_has_permissions')->insert([$assignment, [...$assignment, 'model_id' => 2]]);
    $web = app(ActorResolverContract::class);
    $teams = app(TeamContextContract::class);
    $permissions = app(EffectivePermissionResolver::class);
    $admin = app(SuperAdminGuard::class);
    $policy = new class($permissions, $teams, $web, $admin) extends UserGroupPolicy
    {
        /** @var list<string> */
        public array $abilities = [];

        public bool $hasProductPermission = true;

        protected function permissionFor(string $ability): string
        {
            $this->abilities[] = $ability;

            return 'can-show-users';
        }

        protected function allowsProductRules(Authenticatable $actor, string $ability, ?UserGroup $group): bool
        {
            return $this->hasProductPermission;
        }
    };
    expect($policy->viewAny($member))->toBeTrue()
        ->and($policy->view($member, $group))->toBeTrue()
        ->and($policy->create($member))->toBeTrue()
        ->and($policy->update($member, $group))->toBeTrue()
        ->and($policy->delete($member, $group))->toBeTrue()
        ->and($policy->restore($member, $group))->toBeTrue()
        ->and($policy->forceDelete($member, $group))->toBeTrue()
        ->and($policy->abilities)->toBe(['viewAny', 'view', 'create', 'update', 'delete', 'restore', 'forceDelete'])
        ->and($policy->view(null, $group))->toBeFalse()
        ->and($policy->viewAny(SpatieUser::query()->findOrFail(2)))->toBeFalse()
        ->and($policy->view($member, $sibling))->toBeFalse();
    $policy->hasProductPermission = false;
    expect($policy->view($member, $group))->toBeFalse();
    $policy->hasProductPermission = true;
    $group->is_instance = true;
    expect($policy->view($member, $group))->toBeFalse();
    $group->is_instance = false;
    DB::table('model_has_permissions')->delete();
    expect($policy->update($member, $group))->toBeFalse();
    DB::table('model_has_permissions')->insert($assignment);

    $api = Mockery::mock(ActorResolverContract::class, [
        'current' => new ActorContextData(ActorKindEnum::ApiKey, $member),
    ]);
    $apiPolicy = new class($permissions, $teams, $api, $admin) extends UserGroupPolicy
    {
        protected function permissionFor(string $ability): string
        {
            return 'can-show-users';
        }
    };
    expect($apiPolicy->view($member, $group))->toBeFalse()
        ->and($apiPolicy->viewAny($member))->toBeFalse();
    $defaultProductRules = new class($permissions, $teams, $web, $admin) extends UserGroupPolicy
    {
        protected function permissionFor(string $ability): string
        {
            return 'can-show-users';
        }
    };
    expect($defaultProductRules->view($member, $group))->toBeTrue();
    $unboundWeb = Mockery::mock(ActorResolverContract::class, ['current' => new ActorContextData(ActorKindEnum::WebSession, null)]);
    $unboundPolicy = new ($defaultProductRules::class)($permissions, $teams, $unboundWeb, $admin);
    expect($unboundPolicy->view($member, $group))->toBeTrue();
});

it('rechecks C30 for the registered group policy after an instance administrator loses the role', function (): void {
    $member = SpatieUser::query()->findOrFail(1);
    configurePerimeterRoleContext(null, $member);
    $group = perimeterUserGroup(null, isInstance: true);
    $role = perimeterFixtureRole('super-admin', null);
    $permission = DB::table('permissions')->insertGetId(['name' => 'can-show-users', 'guard_name' => 'web']);
    $subject = ['model_id' => 1, 'model_type' => $member->getMorphClass()];
    DB::table('model_has_roles')->insert([...$subject, 'role_id' => $role, 'organisation_id' => PERIMETER_ORGANISATION]);
    DB::table('model_has_permissions')->insert([...$subject, 'permission_id' => $permission, 'organisation_id' => null]);
    $policy = new class(app(EffectivePermissionResolver::class), app(TeamContextContract::class), app(ActorResolverContract::class), app(SuperAdminGuard::class)) extends UserGroupPolicy
    {
        protected function permissionFor(string $ability): string
        {
            return 'can-show-users';
        }
    };
    app()->instance($policy::class, $policy);
    Gate::policy(UserGroup::class, $policy::class);
    $gate = Gate::forUser($member);

    expect($gate->allows('view', $group))->toBeTrue();
    DB::table('model_has_roles')->where('role_id', $role)->delete();
    expect($gate->allows('view', $group))->toBeFalse()
        ->and($gate->allows('view', perimeterUserGroup(null)))->toBeTrue();
});

it('boots only with every required product adapter and protected configured models', function (): void {
    $provider = new ResourceAccessServiceProvider($this->app);
    expect(fn () => $provider->boot())->toThrow(RuntimeException::class, ResourceRoleDelegationContract::class);
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    expect(fn () => $provider->boot())->toThrow(RuntimeException::class, 'Configured users must use guarded resource role writes.');
    config()->set('auth.providers.users.model', PerimeterRoleFixtureUser::class);
    config()->set('permission.teams', false);
    expect(fn () => $provider->boot())->toThrow(RuntimeException::class, 'Tenant resource grants require Spatie teams.');
    config()->set('permission.teams', true);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('fixture.unguarded', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], model: SpatieUser::class),
    ]));
    expect(fn () => $provider->boot())->toThrow(RuntimeException::class, 'Registered resource models must use the protected perimeter builder.');
});

it('names each missing required resource binding even when other bindings exist', function (string $binding): void {
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    unset($this->app[$binding]);
    $provider = new ResourceAccessServiceProvider($this->app);
    expect(fn () => $provider->boot())->toThrow(RuntimeException::class, "Resource grants require a product binding for {$binding}.");
})->with([
    ResourceRegistryService::class, PerimeterActorResolverContract::class, ActiveUsersContract::class,
    ResourceGrantGovernanceContract::class, ResourceRoleDelegationContract::class,
]);

it('keeps live and retained grants when the retention is the largest integer', function (): void {
    $live = createPerimeterGrant();
    $revoked = createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    app(WriteResourceGrantAction::class)->revoke($revoked, PERIMETER_ORGANISATION, 'fixture-explicit-revocation');
    // An active grant that expires in twelve hours.
    DB::table('resource_grants')->where('public_id', $live)->update(['expires_at' => now('UTC')->addHours(12)->format('Y-m-d H:i:s')]);
    config()->set('access.resource_grants.prune_days', PHP_INT_MAX);
    app(AccessBootChecks::class)->assertConfigValues(config());
    Artisan::registerCommand(app(PruneResourceGrantsCommand::class));

    expect(Artisan::call('access:prune-resource-grants'))->toBe(0)
        ->and(DB::table('resource_grants')->whereIn('public_id', [$live, $revoked])->count())->toBe(2);

    // The longest retention is one hundred years, to the day.
    $this->travelTo(now('UTC')->startOfSecond());
    DB::table('resource_grants')->where('public_id', $live)->update(['expires_at' => now('UTC')->subDays(36500)->addSecond()->format('Y-m-d H:i:s')]);
    DB::table('resource_grants')->where('public_id', $revoked)->update(['revoked_at' => now('UTC')->subDays(36500)->format('Y-m-d H:i:s')]);

    expect(Artisan::call('access:prune-resource-grants'))->toBe(0)
        ->and(DB::table('resource_grants')->whereIn('public_id', [$live, $revoked])->pluck('public_id')->all())->toBe([$live]);
});

it('registers resource migrations and the single-server daily prune only when configured', function (bool $enabled): void {
    config()->set('auth.providers.users.model', PerimeterRoleFixtureUser::class);
    config()->set('access.resource_grants.migrations', $enabled);
    config()->set('access.resource_grants.schedule', $enabled);
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    $provider = new ResourceAccessServiceProvider($this->app);
    $provider->boot();
    $migrationPath = realpath(dirname(__DIR__, 3).'/database/migrations/resources');
    $published = ServiceProvider::pathsToPublish(ResourceAccessServiceProvider::class, 'access-resource-migrations');
    expect(array_map(realpath(...), array_keys($published)))->toContain($migrationPath)
        ->and(array_values($published))->toContain(database_path('migrations'))
        ->and(array_key_exists('access:prune-resource-grants', Artisan::all()))->toBeTrue();
    expect(in_array($migrationPath, array_map(realpath(...), app(Migrator::class)->paths()), true))->toBe($enabled);
    $events = array_values(array_filter(app(Schedule::class)->events(), static fn ($event): bool => str_contains((string) $event->command, 'access:prune-resource-grants')));
    expect($events)->toHaveCount($enabled ? 1 : 0);

    if ($enabled) {
        expect($events[0]->expression)->toBe('0 0 * * *')
            ->and($events[0]->onOneServer)->toBeTrue()->and($events[0]->withoutOverlapping)->toBeTrue();
    }
})->with([true, false]);

it('registers role identity and refuses out-of-context lifecycle changes when enabled', function (): void {
    config()->set('auth.providers.users.model', PerimeterRoleFixtureUser::class);
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    $provider = new ResourceAccessServiceProvider($this->app);
    $provider->register();
    $provider->boot();
    expect(app(ResourceRoleWriteContextService::class))->toBe(app(ResourceRoleWriteContextService::class))
        ->and(app(PerimeterEvaluatorService::class))->toBe(app(PerimeterEvaluatorService::class))
        ->and(app(WriteResourceGrantAction::class))->toBe(app(WriteResourceGrantAction::class));

    $role = new Role;
    event('eloquent.creating: '.Role::class, [$role]);
    $publicId = $role->getAttribute('public_id');
    expect(Str::isUuid($publicId))->toBeTrue();
    event('eloquent.creating: '.Role::class, [$role]);
    expect($role->getAttribute('public_id'))->toBe($publicId);

    $profile = Principal::query()->findOrFail(PERIMETER_CEILING);
    $profile->name = 'Renamed';
    expect($profile->save())->toBeTrue();
    $profile->owner_principal_id = null;
    expect(fn () => $profile->save())->toThrow(RuntimeException::class, 'An established resource principal owner cannot be rebound in place.');
    $group = perimeterUserGroup();
    expect(fn () => $group->delete())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $group->restore())->toThrow(LogicException::class, 'Use the guarded Access role action');
    $guardedUser = PerimeterRoleFixtureUser::query()->findOrFail(1);
    Log::spy();
    expect(fn () => event(new RoleAttachedEvent($guardedUser, [])))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => event(new RoleDetachedEvent($guardedUser, [])))->toThrow(LogicException::class, 'Use the guarded Access role action');
    Log::shouldHaveReceived('warning')->with('A resource role changed outside its guarded transaction.')->twice();
    $unrelated = new class extends Model {};
    event('eloquent.deleting: '.$unrelated::class, [$unrelated]);
});

it('allows a group lifecycle change only for the locked group held by the action', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $group = perimeterUserGroup();
    $sibling = perimeterUserGroup(PERIMETER_SIBLING);
    $group->delete();
    $sibling->delete();
    config()->set('access.resource_grants.enabled', true);

    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->once()->with(Mockery::type(UserGroup::class), 'group-restore', null, [], null, null);
    app()->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);
    $explicitBuilder = $group->newEloquentBuilder($group->getConnection()->query())->whereKey($group->id);

    $group->deleted_at = null;
    expect(fn () => $group->save())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $group->saveQuietly())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $explicitBuilder->update(['deleted_at' => null]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => UserGroup::withTrashed()->whereKey($sibling->id)->restore())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => UserGroup::withTrashed()->whereKey($sibling->id)->update(['user_groups.DELETED_AT' => null]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => UserGroup::withTrashed()->whereKey($sibling->id)->forceDelete())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $action->restore($sibling, isProvisioning: true))->toThrow(LogicException::class, 'outside the authorized boundary');

    $group->refresh();
    $group->name = 'Renamed group';
    expect($group->save())->toBeTrue()
        ->and($group->trashed())->toBeTrue()
        ->and($sibling->fresh()->trashed())->toBeTrue();

    $action->restore($group, isProvisioning: true);
    expect($group->fresh()->trashed())->toBeFalse()
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'group', $group->id))->toBe(1);
    $action->forceDelete($group);
    expect(UserGroup::withTrashed()->find($group->id))->toBeNull()
        ->and($sibling->fresh()->trashed())->toBeTrue();
});

it('guards raw group pivot writes even when a caller opens a transaction', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    config()->set('access.resource_grants.enabled', true);
    $group = perimeterUserGroup();
    $member = SpatieUser::query()->findOrFail(1);
    $role = perimeterFixtureRole('editor');

    DB::transaction(function () use ($group, $member, $role): void {
        foreach (['members' => $member->getKey(), 'roles' => $role] as $relationName => $relatedKey) {
            $relation = $group->{$relationName}();
            expect(fn () => $relation->attach($relatedKey))->toThrow(LogicException::class, 'Use the guarded Access role action')
                ->and(fn () => $relation->sync([$relatedKey]))->toThrow(LogicException::class, 'Use the guarded Access role action')
                ->and(fn () => $relation->sync([]))->toThrow(LogicException::class, 'Use the guarded Access role action')
                ->and(fn () => $relation->detach($relatedKey))->toThrow(LogicException::class, 'Use the guarded Access role action')
                ->and(fn () => $relation->updateExistingPivot($relatedKey, ['updated_at' => now()]))->toThrow(LogicException::class, 'Use the guarded Access role action')
                ->and($relation->exists())->toBeFalse();
        }
    });

    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->times(4);
    app()->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);
    $action->addMember($group, $member, isProvisioning: true);
    $action->addMember($group, $member, expiresAt: new DateTimeImmutable('2099-01-01T00:00:00Z'), isProvisioning: true);
    $action->syncRoles($group, [$role], isProvisioning: true);

    expect($group->members()->sole()->pivot->expires_at)->toBe('2099-01-01 00:00:00')
        ->and($group->roles()->sole()->getKey())->toBe($role);
    $action->syncRoles($group, [], isProvisioning: true);
    expect($group->roles()->exists())->toBeFalse();
});

it('preserves Laravel timestamp touches on product group relations when resource grants are disabled', function (): void {
    Schema::table('roles', static function (Blueprint $table): void {
        $table->timestamps();
    });
    $group = perimeterUserGroup()->setTouchedRelations(['roles']);
    $roles = $group->roles();
    $firstRole = perimeterFixtureRole('editor');
    $secondRole = perimeterFixtureRole('viewer');
    $updatedAt = static fn (int $role): mixed => DB::table('roles')->where('id', $role)->value('updated_at');

    $this->travelTo(new DateTimeImmutable('2026-12-01T10:00:00Z'));
    $roles->attach($firstRole);
    $roles->attach($secondRole, touch: false);
    expect($updatedAt($firstRole))->toBe('2026-12-01 10:00:00')->and($updatedAt($secondRole))->toBeNull();

    $this->travelTo(new DateTimeImmutable('2026-12-01T10:00:01Z'));
    $roles->updateExistingPivot($secondRole, ['updated_at' => now()]);
    expect($updatedAt($firstRole))->toBe('2026-12-01 10:00:01')->and($updatedAt($secondRole))->toBe('2026-12-01 10:00:01');

    $this->travelTo(new DateTimeImmutable('2026-12-01T10:00:02Z'));
    $roles->detach($secondRole);
    expect($updatedAt($firstRole))->toBe('2026-12-01 10:00:02');
});

it('guards reverse group assignments and detects the production relation in conformance', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $member = PerimeterRoleFixtureUser::query()->findOrFail(1);
    $group = perimeterUserGroup();
    $sibling = perimeterUserGroup(PERIMETER_SIBLING);
    $member->groups()->attach($group->id, ['source' => 'fixture']);
    config()->set('access.resource_grants.enabled', true);

    $conformance = new PerimeterConformanceService;
    $conformance->assertGuardedUserGroupRelation($member->groups());
    $unguardedGroups = $member->belongsToMany(UserGroup::class, 'user_group_user', 'user_id', 'user_group_id');
    expect(fn () => $conformance->assertGuardedUserGroupRelation($unguardedGroups))->toThrow(RuntimeException::class, 'Use UserGroup::groupsFor()')
        ->and(fn () => $conformance->assertGuardedUserGroupRelation($group->roles()))->toThrow(RuntimeException::class, 'Use UserGroup::groupsFor()');

    DB::transaction(function () use ($member, $group, $sibling): void {
        app(ResourceRoleWriteContextService::class)->run($member, function () use ($member, $group, $sibling): void {
            $groups = $member->groups();
            expect(fn () => $groups->attach($sibling->id))->toThrow(LogicException::class, 'Use WriteResourceGroupAction')
                ->and(fn () => $groups->sync([$sibling->id]))->toThrow(LogicException::class, 'Use WriteResourceGroupAction')
                ->and(fn () => $groups->detach($group->id))->toThrow(LogicException::class, 'Use WriteResourceGroupAction')
                ->and(fn () => $groups->updateExistingPivot($group->id, ['source' => 'other']))->toThrow(LogicException::class, 'Use WriteResourceGroupAction');
        });
    });

    $storedGroup = $member->groups()->sole();
    $productGroup = new class extends UserGroup {};
    expect($storedGroup->is($group))->toBeTrue()
        ->and($productGroup::groupsFor($member)->sole())->toBeInstanceOf($productGroup::class)
        ->and($storedGroup->pivot->source)->toBe('fixture')
        ->and($storedGroup->pivot->created_at)->not->toBeNull()
        ->and($storedGroup->pivot->updated_at)->not->toBeNull();
});

it('guards group upserts that would change lifecycle or boundary columns', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $sibling = perimeterUserGroup(PERIMETER_SIBLING);
    $sibling->delete();
    config()->set('access.resource_grants.enabled', true);

    $record = ['id' => $sibling->id, 'public_id' => $sibling->public_id, 'name' => 'Renamed group', 'deleted_at' => null];
    $builder = UserGroup::query();
    expect(fn () => $builder->upsert([$record], ['id'], ['deleted_at']))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->upsert([$record], ['id'], ['deleted_at' => null]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->upsert([$record], ['id']))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->upsert($record, ['id']))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->upsert([$record], ['id'], ['organisation_id' => PERIMETER_ORGANISATION]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->upsert([$record], ['id'], ['is_instance' => true]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and($builder->upsert([], ['id'], ['deleted_at']))->toBe(0);

    $builder->upsert([$record], ['id'], ['name']);
    $stored = $sibling->fresh();
    expect($stored->name)->toBe('Renamed group')
        ->and($stored->trashed())->toBeTrue()
        ->and($stored->organisation_id)->toBe(PERIMETER_SIBLING)
        ->and($stored->is_instance)->toBeFalse();
});

it('guards group boundary updates through builders and model saves', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $group = perimeterUserGroup();
    config()->set('access.resource_grants.enabled', true);

    expect(fn () => UserGroup::query()->whereKey($group->id)->update(['organisation_id' => PERIMETER_SIBLING]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => UserGroup::query()->whereKey($group->id)->update(['is_instance' => true]))->toThrow(LogicException::class, 'Use the guarded Access role action');

    $group->organisation_id = PERIMETER_SIBLING;
    expect(fn () => $group->save())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and($group->fresh()->organisation_id)->toBe(PERIMETER_ORGANISATION)
        ->and($group->fresh()->is_instance)->toBeFalse();
});

it('guards group counter writes and their extra attributes', function (): void {
    Schema::table('user_groups', static function (Blueprint $table): void {
        $table->integer('counter')->default(0);
    });
    $group = perimeterUserGroup();
    $group->delete();
    config()->set('access.resource_grants.enabled', true);
    $builder = UserGroup::withTrashed()->whereKey($group->id);

    expect(fn () => $builder->increment('counter', 1, ['deleted_at' => null]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->decrement('counter', 1, ['organisation_id' => PERIMETER_SIBLING]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->incrementEach(['counter' => 1], ['is_instance' => true]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->decrementEach(['counter' => 1], ['deleted_at' => null]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->increment('is_instance'))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->decrement('is_instance'))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->incrementEach(['is_instance' => 1]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $builder->decrementEach(['is_instance' => 1]))->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $group->increment('counter', 1, ['deleted_at' => null]))->toThrow(LogicException::class, 'Use the guarded Access role action');

    expect($builder->increment('counter'))->toBe(1)->and($group->fresh()->counter)->toBe(1)
        ->and($builder->decrement('counter'))->toBe(1)->and($group->fresh()->counter)->toBe(0)
        ->and($builder->incrementEach(['counter' => 3]))->toBe(1)->and($group->fresh()->counter)->toBe(3);

    $this->travelTo(new DateTimeImmutable('2026-12-01T10:00:00Z'));
    expect($builder->decrementEach(['counter' => 1], ['description' => 'Updated count']))->toBe(1);

    $group->refresh();
    expect($group->trashed())->toBeTrue()
        ->and($group->organisation_id)->toBe(PERIMETER_ORGANISATION)
        ->and($group->is_instance)->toBeFalse()
        ->and($group->counter)->toBe(2)
        ->and($group->description)->toBe('Updated count')
        ->and($group->updated_at->toDateTimeString())->toBe('2026-12-01 10:00:00');
});

it('guards direct pivot model persistence on both sides of group assignments', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $group = perimeterUserGroup();
    $member = SpatieUser::query()->findOrFail(1);
    $role = perimeterFixtureRole('editor');
    $membership = ['user_group_id' => $group->id, 'user_id' => $member->id];
    expect($group->members()->newPivot($membership)->save())->toBeTrue();
    config()->set('access.resource_grants.enabled', true);

    $pivot = $group->members()->sole()->pivot;
    $pivot->source = 'fixture';
    $reverse = PerimeterRoleFixtureUser::query()->findOrFail(1)->groups();
    expect(fn () => $group->members()->newPivot($membership)->save())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $pivot->saveQuietly())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $pivot->delete())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $group->roles()->newPivot(['user_group_id' => $group->id, 'role_id' => $role])->save())->toThrow(LogicException::class, 'Use the guarded Access role action')
        ->and(fn () => $reverse->newPivot($membership)->save())->toThrow(LogicException::class, 'Use WriteResourceGroupAction')
        ->and($group->members()->sole()->pivot->source)->toBeNull()
        ->and($group->roles()->exists())->toBeFalse();

    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->once();
    app()->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);
    $action->syncRoles($group, [$role], isProvisioning: true);
    $action->removeMember($group, $member);
    expect($group->roles()->sole()->getKey())->toBe($role)->and($group->members()->exists())->toBeFalse();
});

it("restricts group permission resolution to roles within each group's boundary", function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $member = SpatieUser::query()->findOrFail(1);
    $organisationGroup = perimeterUserGroup();
    $instanceGroup = perimeterUserGroup(null, true);
    $legacyGroup = perimeterUserGroup(null);
    $localRole = perimeterFixtureRole('local editor');
    $globalRole = perimeterFixtureRole('global viewer', null);
    $foreignRole = perimeterFixtureRole('other organisation administrator', PERIMETER_SIBLING);
    $organisationGroup->roles()->attach($localRole);
    $instanceGroup->roles()->attach($globalRole);
    $legacyGroup->roles()->attach($globalRole);

    foreach ([$organisationGroup, $instanceGroup, $legacyGroup] as $group) {
        $group->members()->attach($member);
        DB::table('user_group_role')->insert(['user_group_id' => $group->id, 'role_id' => $foreignRole]);
    }

    foreach ([$localRole => 'can-edit-users', $globalRole => 'can-show-users', $foreignRole => 'can-delete-users'] as $roleId => $permissionName) {
        $permission = DB::table('permissions')->insertGetId(['name' => $permissionName, 'guard_name' => 'web']);
        DB::table('role_has_permissions')->insert(['role_id' => $roleId, 'permission_id' => $permission]);
    }

    $resolver = app(EffectivePermissionResolver::class);
    $source = app(GroupRoleSourceContract::class);
    expect($source)->toBeInstanceOf(GroupRoleWriteSourceContract::class)
        ->and($resolver->hasPermission($member, 'can-delete-users'))->toBeFalse()
        ->and($resolver->permissionsFor($member))->toBe(['can-edit-users', 'can-show-users'])
        ->and($resolver->roleNamesFor($member))->toBe(['global viewer', 'local editor'])
        ->and($source->allRoleIdsFor($member))->toBe([$localRole, $globalRole])
        ->and($source->instanceRoleIdsFor($member))->toBe([$globalRole]);

    DB::transaction(function () use ($source, $member, $localRole, $globalRole): void {
        $source->withLockingReads(function () use ($source, $member, $localRole, $globalRole): void {
            expect($source->roleIdsFor($member))->toBe([$localRole, $globalRole, $globalRole]);
            DB::table('user_group_user')->where('user_id', $member->id)->update(['starts_at' => now('UTC')->addDay()]);
            expect($source->scheduledRoleIdsFor($member))->toBe([$localRole, $globalRole, $globalRole])
                ->and($source->scheduledInstanceRoleIdsFor($member))->toBe([$globalRole])
                ->and($source->allRoleIdsFor($member))->toBe([]);
        });
    });
});

it('RT33 keeps product group sources within the active role boundary', function (?string $currentOrganisation, array $expectedRoles, array $expectedPermissions): void {
    configurePerimeterRoleContext($currentOrganisation);
    $member = SpatieUser::query()->findOrFail(1);
    $roles = [
        'local editor' => perimeterFixtureRole('local editor'),
        'global viewer' => perimeterFixtureRole('global viewer', null),
        'sibling administrator' => perimeterFixtureRole('sibling administrator', PERIMETER_SIBLING),
        'unassigned global role' => perimeterFixtureRole('unassigned global role', null),
    ];

    foreach (['local editor' => 'can-edit-users', 'global viewer' => 'can-show-users', 'sibling administrator' => 'can-delete-users', 'unassigned global role' => 'can-invite-users'] as $name => $permissionName) {
        $permission = DB::table('permissions')->insertGetId(['name' => $permissionName, 'guard_name' => 'web']);
        DB::table('role_has_permissions')->insert(['role_id' => $roles[$name], 'permission_id' => $permission]);
    }

    $groupSource = Mockery::mock(GroupRoleSourceContract::class);
    $groupSource->shouldReceive('roleIdsFor')->with($member)->andReturn([$roles['local editor'], $roles['global viewer'], $roles['sibling administrator']]);
    $groupSource->shouldReceive('instanceRoleIdsFor')->with($member)->andReturn([]);
    app()->instance(GroupRoleSourceContract::class, $groupSource);

    $resolver = app(EffectivePermissionResolver::class);
    $expectedRoleIds = array_map(fn (string $name): string => (string) $roles[$name], $expectedRoles);
    sort($expectedRoleIds, SORT_STRING);

    expect($resolver->hasPermission($member, 'can-delete-users'))->toBeFalse()
        ->and($resolver->permissionsFor($member))->toBe($expectedPermissions)
        ->and($resolver->roleNamesFor($member))->toBe($expectedRoles)
        ->and($resolver->effectiveRoleIds($member))->toBe($expectedRoleIds);
})->with([
    'organisation context' => [PERIMETER_ORGANISATION, ['global viewer', 'local editor'], ['can-edit-users', 'can-show-users']],
    'instance context' => [null, ['global viewer'], ['can-show-users']],
]);

it('checks the role boundary again when loading group permissions', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $member = SpatieUser::query()->findOrFail(1);
    $role = perimeterFixtureRole('local editor');
    $permission = DB::table('permissions')->insertGetId(['name' => 'can-edit-users', 'guard_name' => 'web']);
    DB::table('role_has_permissions')->insert(['role_id' => $role, 'permission_id' => $permission]);

    $groupSource = Mockery::mock(GroupRoleSourceContract::class);
    $groupSource->shouldReceive('roleIdsFor')->andReturn([$role]);
    $groupSource->shouldReceive('instanceRoleIdsFor')->andReturn([]);
    app()->instance(GroupRoleSourceContract::class, $groupSource);

    $hasMoved = false;
    DB::listen(static function (QueryExecuted $query) use ($role, &$hasMoved): void {
        // Change the role definition after the current-team name query returns.
        if (! $hasMoved && str_starts_with($query->sql, 'select') && $query->bindings === [$role, PERIMETER_ORGANISATION]) {
            $hasMoved = true;
            DB::table('roles')->where('id', $role)->update(['organisation_id' => PERIMETER_SIBLING]);
        }
    });

    expect(app(EffectivePermissionResolver::class)->permissionsFor($member))->toBe([])
        ->and($hasMoved)->toBeTrue();
});

it('counts group roles from other teams when checking super-admin exclusivity', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $member = SpatieUser::query()->findOrFail(1);
    $superAdmin = perimeterFixtureRole('super-admin', null);
    $siblingRole = perimeterFixtureRole('sibling editor', PERIMETER_SIBLING);

    $groupSource = Mockery::mock(GroupRoleSourceContract::class, ListsAllGroupRolesContract::class);
    $groupSource->shouldReceive('instanceRoleIdsFor')->with($member)->andReturn([$superAdmin]);
    $groupSource->shouldReceive('allRoleIdsFor')->with($member)->andReturn([$superAdmin, $siblingRole]);
    app()->instance(GroupRoleSourceContract::class, $groupSource);

    $resolver = app(EffectivePermissionResolver::class);
    expect($resolver->holdsMixedSuperAdmin($member))->toBeTrue()
        ->and($resolver->isSuperAdmin($member))->toBeFalse();
});

it('rejects out-of-scope group role pivots before mutating assignments', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $localRole = perimeterFixtureRole('local viewer');
    $globalRole = perimeterFixtureRole('global viewer', null);
    $foreignRole = perimeterFixtureRole('foreign viewer', PERIMETER_SIBLING);
    $group = perimeterUserGroup();
    $foreignGroup = perimeterUserGroup(PERIMETER_SIBLING);
    $instance = perimeterUserGroup(null, true);
    $scopeMessage = 'A group can only be assigned global roles or roles from its own organisation.';
    $identityMessage = 'Group role pivot keys must match the group and cannot be changed.';
    $relation = $group->roles();
    $relation->attach($localRole);
    $pivot = $relation->sole()->pivot;
    $roleModel = $relation->getRelated();
    $member = SpatieUser::query()->findOrFail(1);
    expect($pivot->where('user_group_id', $group->id)->exists())->toBeTrue();

    expect(fn () => $relation->attach([$globalRole, $foreignRole]))->toThrow(LogicException::class, $scopeMessage)
        ->and(fn () => $relation->sync([$globalRole, $foreignRole]))->toThrow(LogicException::class, $scopeMessage)
        ->and(fn () => $relation->toggle([$localRole, $foreignRole]))->toThrow(LogicException::class, $scopeMessage)
        ->and(fn () => $instance->roles()->attach($localRole))->toThrow(LogicException::class, $scopeMessage)
        ->and(fn () => $relation->attach($globalRole, ['user_group_id' => $foreignGroup->id]))->toThrow(LogicException::class, 'assignment keys')
        ->and(fn () => $relation->sync([$localRole => ['role_id' => $foreignRole]]))->toThrow(LogicException::class, 'assignment keys')
        ->and(fn () => $relation->withPivotValue('role_id', $foreignRole)->attach($globalRole))->toThrow(LogicException::class, 'assignment keys')
        ->and(fn () => $group->roles()->updateExistingPivot($localRole, ['role_id' => $foreignRole]))->toThrow(LogicException::class, 'assignment keys')
        ->and(fn () => $group->roles()->attach(new Role))->toThrow(LogicException::class, 'persisted role')
        ->and(fn () => $group->roles()->newPivot(['user_group_id' => $group->id, 'role_id' => $foreignRole])->save())->toThrow(LogicException::class, $scopeMessage)
        ->and(fn () => $group->roles()->newPivot(['user_group_id' => $foreignGroup->id, 'role_id' => $globalRole])->save())->toThrow(LogicException::class, $identityMessage)
        ->and(fn () => $group->roles()->newPivot(['role_id' => $globalRole])->save())->toThrow(LogicException::class, $identityMessage)
        ->and(fn () => $pivot->forceFill(['role_id' => $foreignRole])->saveQuietly())->toThrow(LogicException::class, $identityMessage)
        ->and(fn () => $group->roles()->newExistingPivot(['user_group_id' => $foreignGroup->id, 'role_id' => $localRole])
            ->forceFill(['user_group_id' => $group->id])->save())->toThrow(LogicException::class, $identityMessage)
        ->and(fn () => UserGroupAssignmentPivot::fromAttributes($member, ['user_group_id' => $group->id, 'role_id' => $globalRole], 'user_group_role')->setRelatedModel($roleModel)->save())->toThrow(LogicException::class, 'needs its group and role models')
        ->and(fn () => UserGroupAssignmentPivot::fromAttributes($group, ['user_group_id' => $group->id, 'role_id' => $globalRole], 'user_group_role')->save())->toThrow(LogicException::class, 'needs its group and role models')
        ->and(fn () => $group->roles()->attach([$globalRole, $localRole]))->toThrow(QueryException::class)
        ->and($group->roles()->allRelatedIds()->all())->toBe([$localRole]);

    foreach (['increment', 'decrement', 'incrementQuietly', 'decrementQuietly'] as $method) {
        expect(fn () => $pivot->{$method}('role_id'))->toThrow(LogicException::class, 'counter updates');
    }

    foreach (['incrementEach', 'decrementEach', 'incrementEachQuietly', 'decrementEachQuietly'] as $method) {
        expect(fn () => $pivot->{$method}(['role_id' => 1]))->toThrow(LogicException::class, 'counter updates');
    }

    // The boundary comes from storage even when the caller's model was changed in memory.
    $group->organisation_id = PERIMETER_SIBLING;
    expect(fn () => $group->roles()->attach($foreignRole))->toThrow(LogicException::class, $scopeMessage);
    $group->refresh();

    config()->set('access.resource_grants.enabled', true);
    expect(fn () => $group->roles()->attach([]))->toThrow(LogicException::class, 'Use the guarded Access role action');
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange')->twice();
    app()->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);

    expect(fn () => $action->syncRoles($group, [$foreignRole], isProvisioning: true))->toThrow(LogicException::class, $scopeMessage)
        ->and($group->roles()->allRelatedIds()->all())->toBe([$localRole]);

    $action->syncRoles($group, [$globalRole, $globalRole], isProvisioning: true);
    expect($group->roles()->allRelatedIds()->all())->toBe([$globalRole]);
});

it('rejects retaining an out-of-scope role through a group role sync', function (): void {
    $group = perimeterUserGroup();
    $role = perimeterFixtureRole('foreign reader', PERIMETER_SIBLING);
    DB::table('user_group_role')->insert(['user_group_id' => $group->id, 'role_id' => $role]);

    expect(fn () => $group->roles()->syncWithoutDetaching([$role]))->toThrow(LogicException::class, 'its own organisation');

    $group->roles()->sync([]);
    expect($group->roles()->allRelatedIds()->all())->toBe([]);
});

it('preserves scheduled roles and membership locks for a decorated group role source', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $member = SpatieUser::query()->findOrFail(1);
    $instance = perimeterUserGroup(null, true);
    $organisation = perimeterUserGroup();
    $instance->roles()->attach(perimeterFixtureRole('super-admin', null));
    $organisation->roles()->attach(perimeterFixtureRole('local reader'));
    $startsAt = now('UTC')->addDay();
    $instance->members()->attach($member, ['starts_at' => $startsAt]);
    $organisation->members()->attach($member, ['starts_at' => $startsAt]);

    $source = app(GroupRoleSourceContract::class);
    $decorator = Mockery::mock(GroupRoleWriteSourceContract::class);
    $decorator->shouldReceive('scheduledInstanceRoleIdsFor')->with($member)->twice()->andReturnUsing($source->scheduledInstanceRoleIdsFor(...));
    $decorator->shouldReceive('scheduledRoleIdsFor')->with($member)->once()->andReturnUsing($source->scheduledRoleIdsFor(...));
    $decorator->shouldReceive('allRoleIdsFor')->with($member)->once()->andReturnUsing($source->allRoleIdsFor(...));
    $decorator->shouldReceive('lockMembershipsOf')->with($member)->once()->andReturnUsing($source->lockMembershipsOf(...));
    $decorator->shouldReceive('withLockingReads')->once()->andReturnUsing($source->withLockingReads(...));
    app()->instance(GroupRoleSourceContract::class, $decorator);

    $resolver = app(EffectivePermissionResolver::class);
    DB::transaction(function () use ($resolver, $member): void {
        $resolver->lockRoleAssignments($member);
        $resolver->withLockingReads(function () use ($resolver, $member): void {
            expect($resolver->hasScheduledSuperAdminRole($member))->toBeTrue()
                ->and($resolver->hasConflictingSuperAdminAssignments($member))->toBeTrue();
        });
    });
});

it('refuses deny at the write boundary and fails closed on a stored non-allow effect', function (string $storedEffect): void {
    expect(fn () => createPerimeterGrant(effect: GrantEffectEnum::Deny))->toThrow(InvalidArgumentException::class);
    $grant = createPerimeterGrant();
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeTrue();
    DB::table('resource_grants')->where('public_id', $grant)->update(['effect' => $storedEffect]);
    createPerimeterGrant();
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeFalse()
        ->and($evaluator->allowsMany(perimeterRequest(), [1]))->toBe([])
        ->and($evaluator->orderedKeys(perimeterRequest(), null, 10))->toBe([]);
})->with([
    'reserved deny' => GrantEffectEnum::Deny->value,
    'unrecognised effect' => 'future-effect-value',
    'case variant' => 'ALLOW',
    'trailing space' => 'allow ',
]);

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

it('matches the legacy union evaluator for generated grants on a narrow read relation', function (): void {
    DB::table('perimeter_fixtures')->where('id', 3)->update(['product_id' => PERIMETER_SIBLING, 'visibility' => 'restricted']);
    DB::table('perimeter_fixtures')->insert(['id' => 5, 'organisation_id' => PERIMETER_ORGANISATION,
        'product_id' => PERIMETER_PRODUCT, 'area' => 'policy', 'path' => 'docs/handbook', 'visibility' => 'internal']);
    DB::statement('CREATE VIEW perimeter_selected AS SELECT * FROM perimeter_fixtures WHERE id <= 4');
    DB::statement("CREATE VIEW perimeter_union AS SELECT perimeter_selected.*, 'selected' AS record_type FROM perimeter_selected
        UNION ALL SELECT perimeter_fixtures.*, 'other' AS record_type FROM perimeter_fixtures WHERE id > 4");

    try {
        $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
            new ResourceTypeData('fixture.item', 'perimeter_union', 'id', 'organisation_id', ['read'],
                scopes: ['product' => new ResourceRelationData('perimeter_fixtures', 'id', 'product_id', 'organisation_id')], attributes: [
                    'fixture.area' => new ResourceAttributeData('area', 'text', ['equals']),
                    'fixture.path' => new ResourceAttributeData('path', 'text', ['prefix']),
                    'fixture.visibility' => new ResourceAttributeData('visibility', 'text', ['at_most'], order: ['public', 'internal', 'restricted']),
                ], candidateTables: ['selected' => 'perimeter_selected']),
        ]));
        $actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web');
        (new ResourceAccessServiceProvider($this->app))->register();
        $evaluator = app(PerimeterEvaluatorService::class);
        $reference = app(LegacyPerimeterReadService::class);
        $kit = new PerimeterConformanceService;
        $product = new ResourceScopeData('product', PERIMETER_PRODUCT);
        $requests = [perimeterRequest(), new PerimeterRequestData('fixture.item', 'read', PERIMETER_ORGANISATION, $product)];
        $area = ['fixture.area' => ['version' => 1, 'operator' => 'equals', 'value' => 'policy']];
        $path = ['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/handbook']];
        $visibility = ['fixture.visibility' => ['version' => 1, 'operator' => 'at_most', 'level' => 'internal']];
        $clauses = [[], $area + $path + $visibility, ['access.any-of' => [$area + $path, $visibility]], $area, $path];
        $observe = static function (SqlBuilder $keys, string $table, ?string $recordType = null): array {
            $matching = DB::table("{$table} as candidate")->useWritePdo()->whereExists(
                $keys->selectRaw('1')->whereColumn('access_authorized.record_key', 'candidate.id')
                    ->whereColumn('access_authorized.boundary_key', 'candidate.organisation_id'),
            );

            if ($recordType !== null) {
                $matching->where('candidate.record_type', $recordType);
            }

            return ['count' => (clone $matching)->count(),
                'keys' => $matching->where('candidate.id', '<=', 4)->orWhereRaw('1 = 0')->orderBy('candidate.id')->pluck('candidate.id')->all()];
        };

        for ($case = 0; $case < (1 << count($clauses)); $case++) {
            DB::table('resource_grants')->delete();

            foreach ($clauses as $index => $constraints) {
                if (($case & (1 << $index)) === 0) {
                    continue;
                }

                app(WriteResourceGrantAction::class)->create(proposedPerimeterGrant([
                    'constraints' => $constraints,
                    'scope' => $index % 2 === 0 ? $product : new ResourceScopeData('boundary'),
                ]), isProvisioning: true);
            }

            if ($case % 7 === 0 && $case > 0) {
                DB::table('resource_grants')->where('id', DB::table('resource_grants')->min('id'))->update(['effect' => 'deny']);
            }

            foreach ($requests as $request) {
                $legacy = $observe($reference->query($request, $actor), 'perimeter_union', 'selected');

                if ($case === 1) {
                    expect($legacy['count'])->toBe(2);
                }

                $constraint = $evaluator->constraintFor($request, 'selected');
                $kit->assertSurfaces(['count and list'], [
                    'count and list' => fn (): array => $observe($constraint->query(), 'perimeter_selected'),
                ], ['count and list' => $legacy]);
            }
        }

        expect($evaluator->constraintFor($requests[0], 'selected')->query()->toSql())->toContain('perimeter_selected')
            ->not->toContain('perimeter_union')
            ->and($evaluator->constraintFor($requests[0])->query()->toSql())->toContain('perimeter_union')
            ->and(fn () => $evaluator->constraintFor($requests[0], 'perimeter_union'))
            ->toThrow(PerimeterMissingException::class, 'The read candidate is not registered');
    } finally {
        DB::statement('DROP VIEW perimeter_union');
        DB::statement('DROP VIEW perimeter_selected');
    }
})->group('perimeter-conformance');

it('keeps memoized constraints live through grant, actor, request and job changes', function (): void {
    config()->set('auth.providers.users.model', PerimeterRoleFixtureUser::class);
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    $provider = new ResourceAccessServiceProvider($this->app);
    $provider->register();
    $provider->boot();
    $job = new SyncJob($this->app, '{"uuid":"fixture","data":[]}', 'sync', 'default');
    $boundaries = [
        new RequestHandled(Request::create('/'), new Response),
        new JobProcessing('sync', $job),
        new JobProcessed('sync', $job),
        new JobFailed('sync', $job, new RuntimeException('fixture failure')),
        'Laravel\\Octane\\Events\\RequestReceived',
        'Laravel\\Octane\\Events\\RequestTerminated',
        'Laravel\\Octane\\Events\\TaskTerminated',
        'Laravel\\Octane\\Events\\TickTerminated',
    ];
    Event::dispatch($boundaries[0]);
    $request = perimeterRequest();
    $evaluator = app(PerimeterEvaluatorService::class);
    $epochs = app(ResourceEpochService::class);
    expect(app(ResourceEpochService::class))->toBe($epochs);
    $constraint = $evaluator->constraintFor($request);
    expect($evaluator->constraintFor($request))->toBe($constraint)
        ->and($evaluator->constraintFor(perimeterRequest()))->not->toBe($constraint)
        ->and($constraint->query()->exists())->toBeFalse();

    $grant = createPerimeterGrant();
    $composed = $constraint->query();
    expect($composed->exists())->toBeTrue();
    $constraint->query()->where('record_key', -1);
    expect($constraint->query()->exists())->toBeTrue();

    $actors = app(PerimeterActorResolverContract::class);
    expect($actors)->toBeInstanceOf(PerimeterFixtureActorResolver::class);
    $actor = $actors->actor;
    $actors->actor = new PerimeterActorData(PERIMETER_CEILING, PERIMETER_ORGANISATION, 'web');
    expect($constraint->query()->exists())->toBeFalse();
    $actors->actor = $actor;
    expect($constraint->query()->exists())->toBeTrue();

    app(WriteResourceGrantAction::class)->revoke($grant, PERIMETER_ORGANISATION, 'fixture');
    expect($constraint->query()->exists())->toBeFalse()->and($composed->exists())->toBeFalse();

    foreach ($boundaries as $boundary) {
        $previousConstraint = $evaluator->constraintFor($request);
        Event::dispatch($boundary);
        expect($evaluator->constraintFor($request))->not->toBe($previousConstraint);
    }

    $this->app->forgetScopedInstances();
    expect(app(PerimeterEvaluatorService::class))->not->toBe($evaluator)
        ->and(app(ResourceEpochService::class))->toBe($epochs);
});

it('reuses one database freshness session throughout a long-lived worker', function (): void {
    (new ResourceAccessServiceProvider($this->app))->register();
    $database = DB::connection();
    $countSessions = static fn (): int => (int) $database->scalar(match ($database->getDriverName()) {
        'pgsql' => 'select count(*) from pg_stat_activity where datname = current_database()',
        default => 'select count(*) from information_schema.processlist where db = database()',
    });
    $initialSessions = $countSessions();

    for ($scope = 0; $scope < 6; $scope++) {
        $this->app->forgetScopedInstances();
        $database->transaction(static fn () => app(ResourceEpochService::class)
            ->assertCurrent($database, static fn (): array => []));
        expect($countSessions())->toBe($initialSessions + 1);
    }
})->skip(fn () => DB::connection()->getDriverName() === 'sqlite', 'Server database sessions only');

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
        GrantSubjectEnum::Role, perimeterRolePublicId($role), PERIMETER_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'reader', GrantEffectEnum::Allow, bundleVersion: 1,
    ), isProvisioning: true);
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
    $ownerEquivalent = createPerimeterGrant(type: ResourceRegistryService::OWNER_EQUIVALENT, action: ResourceRegistryService::FOLLOW_OWNER, subject: PERIMETER_CEILING);
    expect($evaluator->allows(perimeterRequest(type: 'fixture.added'), 1))->toBeTrue();
    $profile = DB::table('resource_grants')->where('public_id', $ownerEquivalent);
    $now = now('UTC')->format('Y-m-d H:i:s');

    foreach ([
        ['starts_at' => '2099-01-01 00:00:00'], ['expires_at' => $now], ['schema_version' => 2], ['revoked_at' => $now],
        ['scope_kind' => 'product', 'scope_public_id' => PERIMETER_PRODUCT],
        ['source' => 'fixture.unregistered', 'source_public_id' => PERIMETER_PRODUCT, 'source_slot' => 2, 'source_revision' => 1],
    ] as $invalid) {
        $profile->update($invalid);
        expect($evaluator->allows(perimeterRequest(type: 'fixture.added'), 1))->toBeFalse();
        $profile->update([
            'starts_at' => null, 'expires_at' => null, 'schema_version' => 1, 'revoked_at' => null,
            'scope_kind' => 'boundary', 'scope_public_id' => null,
            'source' => 'manual', 'source_public_id' => null, 'source_slot' => null, 'source_revision' => null,
        ]);
    }

    $profile->update(['effect' => 'deny', 'revoked_at' => $now]);
    createPerimeterGrant(subject: PERIMETER_CEILING, type: 'fixture.added', constraints: [], action: 'read');
    $profile->update(['revoked_at' => null]);
    expect($evaluator->allows(perimeterRequest(type: 'fixture.added'), 1))->toBeFalse();
    $profile->update(['effect' => 'future-effect-value']);
    expect($evaluator->allows(perimeterRequest(type: 'fixture.added'), 1))->toBeFalse();
    $profile->update(['effect' => 'allow']);
    DB::table('users')->where('id', 1)->update(['is_active' => false]);
    expect($evaluator->allows(perimeterRequest(type: 'fixture.added'), 1))->toBeFalse();
});

it('rolls back a revoke when the mirror or durable audit fails and does not restore a retired revision', function (): void {
    $writer = app(WriteResourceGrantAction::class);
    $grant = new ResourceGrantData(GrantSubjectEnum::Principal, PERIMETER_PERSON, PERIMETER_ORGANISATION, 'fixture.item',
        new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow,
        source: 'fixture.import', sourcePublicId: (string) Str::uuid7(), sourceSlot: 1, sourceRevision: 1);
    $identity = $writer->create($grant, isProvisioning: true);
    expect($writer->create($grant, isProvisioning: true))->toBe($identity);
    $governance = app(ResourceGrantGovernanceContract::class);
    $governance->shouldRefuse = true;
    expect(fn () => $writer->revoke($identity, PERIMETER_ORGANISATION, 'removed'))->toThrow(RuntimeException::class);
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeTrue();
    $governance->shouldRefuse = false;
    expect($writer->revoke($identity, PERIMETER_ORGANISATION, 'removed'))->toBeTrue()
        ->and($writer->create($grant, isProvisioning: true))->toBeNull()
        ->and(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
});

it('rejects invalid grant shapes without writing a grant, term, source slot or audit', function (array $overrides, string $message, string $exceptionClass = InvalidArgumentException::class): void {
    expect(fn () => app(WriteResourceGrantAction::class)->create(proposedPerimeterGrant($overrides), isProvisioning: true))->toThrow($exceptionClass, $message)
        ->and(DB::table('resource_grants')->count())->toBe(0)
        ->and(DB::table('resource_grant_terms')->count())->toBe(0)
        ->and(DB::table('resource_grant_source_slots')->count())->toBe(0)
        ->and(DB::table('perimeter_audit_fixtures')->count())->toBe(0);
})->with([
    'invalid organisation' => [['organisationId' => 'unknown'], 'Invalid grant boundary, window or effect.'],
    'uppercase organisation' => [['organisationId' => strtoupper(PERIMETER_ORGANISATION)], 'Invalid grant boundary, window or effect.'],
    'empty window' => [['startsAt' => new DateTimeImmutable('2026-01-01 UTC'), 'expiresAt' => new DateTimeImmutable('2026-01-01 UTC')], 'Invalid grant boundary, window or effect.'],
    'descending window' => [['startsAt' => new DateTimeImmutable('2026-01-03 UTC'), 'expiresAt' => new DateTimeImmutable('2026-01-01 UTC')], 'Invalid grant boundary, window or effect.'],
    'principal needs UUID' => [['subject' => 'a-person'], 'Invalid grant principal.'],
    'principal needs string' => [['subject' => 1], 'must be of type string', TypeError::class],
    'principal UUID is lowercase' => [['subject' => strtoupper(PERIMETER_PERSON)], 'Invalid grant principal.'],
    'principal missing' => [['subject' => PERIMETER_PRODUCT], 'Invalid grant principal.'],
    'principal in another boundary' => [['organisationId' => PERIMETER_SIBLING], 'Invalid grant principal.'],
    'group requires public UUID' => [['subjectKind' => GrantSubjectEnum::Group, 'subject' => '22'], 'Invalid grant group.'],
    'group missing' => [['subjectKind' => GrantSubjectEnum::Group, 'subject' => PERIMETER_PRODUCT], 'Invalid grant group.'],
    'role requires public UUID' => [['subjectKind' => GrantSubjectEnum::Role, 'subject' => '22'], 'Invalid grant role.'],
    'role missing' => [['subjectKind' => GrantSubjectEnum::Role, 'subject' => PERIMETER_PRODUCT], 'Invalid grant role.'],
    'audience needs key' => [['subjectKind' => GrantSubjectEnum::Audience, 'subject' => 22], 'must be of type string', TypeError::class],
    'audience missing' => [['subjectKind' => GrantSubjectEnum::Audience, 'subject' => 'staff'], 'Invalid grant audience.'],
    'unknown resource' => [['resourceType' => 'missing'], 'Invalid reserved owner-equivalent grant.'],
    'reserved special action' => [['resourceType' => 'access.owner-equivalent', 'subject' => PERIMETER_CEILING], 'Invalid reserved owner-equivalent grant.'],
    'no wildcard for person' => [['resourceType' => 'access.owner-equivalent', 'actionKey' => 'access.follow-owner'], 'Invalid reserved owner-equivalent grant.'],
    'wildcard cannot be bundle' => [['resourceType' => 'access.owner-equivalent', 'actionKey' => 'access.follow-owner', 'subject' => PERIMETER_CEILING, 'bundleVersion' => 1], 'Invalid reserved owner-equivalent grant.'],
    'wildcard cannot have terms' => [['resourceType' => 'access.owner-equivalent', 'actionKey' => 'access.follow-owner', 'subject' => PERIMETER_CEILING, 'constraints' => ['x' => 1]], 'Invalid reserved owner-equivalent grant.'],
    'wildcard cannot specify scope' => [['resourceType' => 'access.owner-equivalent', 'actionKey' => 'access.follow-owner', 'subject' => PERIMETER_CEILING, 'scope' => new ResourceScopeData('product', PERIMETER_PRODUCT)], 'Invalid reserved owner-equivalent grant.'],
    'no unregistered action' => [['actionKey' => 'delete'], 'Invalid registered grant action, boundary or scope.'],
    'no unregistered bundle' => [['actionKey' => 'reader', 'bundleVersion' => 2], 'Invalid registered grant action, boundary or scope.'],
    'no unregistered scope' => [['scope' => new ResourceScopeData('path', PERIMETER_PRODUCT)], 'Invalid registered grant action, boundary or scope.'],
    'no cross-boundary scope key' => [['scope' => new ResourceScopeData('product', PERIMETER_SIBLING)], 'Grant scope does not exist in this boundary.'],
    'only ceilings can bind a role' => [['constraints' => ['access.role-binding' => ['version' => 1, 'mode' => 'allowlist', 'values' => [PERIMETER_PERSON]]]], 'Role binding is valid only on a ceiling grant.'],
    'role binding requires top-level proof' => [['subject' => PERIMETER_CEILING, 'constraints' => ['access.any-of' => [['access.role-binding' => ['version' => 1, 'mode' => 'allowlist', 'values' => [PERIMETER_PERSON]]]]]], 'Role binding is valid only on a ceiling grant.'],
    'manual source id' => [['sourcePublicId' => PERIMETER_PRODUCT], 'A manual grant cannot carry source revision fields.'],
    'manual source slot' => [['sourceSlot' => 0], 'A manual grant cannot carry source revision fields.'],
    'manual source revision' => [['sourceRevision' => 1], 'A manual grant cannot carry source revision fields.'],
    'unregistered source' => [['source' => 'fixture.other', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 0, 'sourceRevision' => 1], 'Invalid grant provenance.'],
    'missing source id' => [['source' => 'fixture.import', 'sourceSlot' => 0, 'sourceRevision' => 1], 'Invalid grant provenance.'],
    'invalid source id' => [['source' => 'fixture.import', 'sourcePublicId' => 'missing', 'sourceSlot' => 0, 'sourceRevision' => 1], 'Invalid grant provenance.'],
    'missing source slot' => [['source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceRevision' => 1], 'Invalid grant provenance.'],
    'negative source slot' => [['source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => -1, 'sourceRevision' => 1], 'Invalid grant provenance.'],
    'oversized source slot' => [['source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 65536, 'sourceRevision' => 1], 'Invalid grant provenance.'],
    'missing source revision' => [['source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 0], 'Invalid grant provenance.'],
    'zero source revision' => [['source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 0, 'sourceRevision' => 0], 'Invalid grant provenance.'],
]);

it('keeps owner-equivalent and enumerated profiles mutually exclusive through the live window', function (): void {
    $writer = app(WriteResourceGrantAction::class);
    $equivalent = proposedPerimeterGrant([
        'subject' => PERIMETER_CEILING, 'resourceType' => ResourceRegistryService::OWNER_EQUIVALENT, 'actionKey' => ResourceRegistryService::FOLLOW_OWNER,
    ]);
    $enumerated = proposedPerimeterGrant(['subject' => PERIMETER_CEILING, 'expiresAt' => new DateTimeImmutable('2027-01-01 UTC')]);
    $this->travelTo(now('UTC')->setDate(2026, 12, 31)->setTime(12, 0));
    $limited = $writer->create($enumerated, isProvisioning: true);
    expect(fn () => $writer->create($equivalent, isProvisioning: true))->toThrow(InvalidArgumentException::class, 'one arm and a verified human owner');
    $this->travelTo(now('UTC')->setDate(2027, 1, 1)->setTime(0, 0));
    DB::table('principals')->where('id', PERIMETER_CEILING)->update(['owner_principal_id' => null]);
    expect(fn () => $writer->create($equivalent, isProvisioning: true))->toThrow(InvalidArgumentException::class, 'one arm and a verified human owner');
    DB::table('principals')->where('id', PERIMETER_CEILING)->update(['owner_principal_id' => PERIMETER_PERSON]);
    DB::table('principals')->where('id', PERIMETER_PERSON)->update(['deactivated_at' => now('UTC')]);
    expect(fn () => $writer->create($equivalent, isProvisioning: true))->toThrow(InvalidArgumentException::class, 'one arm and a verified human owner');
    DB::table('principals')->where('id', PERIMETER_PERSON)->update(['deactivated_at' => null]);
    $profile = $writer->create($equivalent, isProvisioning: true);
    expect(Str::isUuid($profile))->toBeTrue()
        ->and(fn () => createPerimeterGrant(subject: PERIMETER_CEILING))->toThrow(InvalidArgumentException::class, 'An enumerated profile cannot also follow its owner.');
    expect($writer->revoke($profile, PERIMETER_ORGANISATION, 'removed'))->toBeTrue()
        ->and(createPerimeterGrant(subject: PERIMETER_CEILING))->not->toBe($limited);
});

it('atomically replaces a newer source revision while preserving prior identity and events', function (): void {
    Event::fake([ResourceGrantCreatedEvent::class, ResourceGrantRevokedEvent::class]);
    $this->freezeSecond();
    $sourceFields = ['source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 65535];
    $original = proposedPerimeterGrant([...$sourceFields, 'sourceRevision' => 1]);
    $replacement = proposedPerimeterGrant([...$sourceFields, 'sourceRevision' => 2,
        'startsAt' => new DateTimeImmutable('2026-07-12 08:15:00 +04:00'),
        'expiresAt' => new DateTimeImmutable('2039-07-12 08:15:00 +04:00'), 'metadata' => ['managed' => true],
        'scope' => new ResourceScopeData('product', PERIMETER_PRODUCT)]);
    $writer = app(WriteResourceGrantAction::class);
    $firstId = $writer->create($original, isProvisioning: true);
    expect($writer->create($original, isProvisioning: true))->toBe($firstId)
        ->and(fn () => $writer->create($replacement, isProvisioning: true))->toThrow(InvalidArgumentException::class, 'A source update must replace the current revision.')
        ->and(fn () => $writer->replace($firstId, $original, 'revision-change', isProvisioning: true))->toThrow(RuntimeException::class, 'The replacement grant revision was retired.')
        ->and(DB::table('resource_grants')->where('public_id', $firstId)->value('revoked_at'))->toBeNull();
    $governance = app(ResourceGrantGovernanceContract::class);
    $governance->grantor = 1;
    $this->travel(1)->second();
    $secondId = $writer->replace($firstId, $replacement, 'revision-change', isProvisioning: true);
    expect($secondId)->not->toBe($firstId)->and(Str::isUuid($secondId))->toBeTrue();
    expect($writer->revoke($firstId, PERIMETER_ORGANISATION, 'removed'))->toBeFalse()
        ->and($writer->revoke($secondId, PERIMETER_SIBLING, 'removed'))->toBeFalse()
        ->and($writer->create($original, isProvisioning: true))->toBeNull()
        ->and(fn () => $writer->replace($firstId, $replacement, 'revision-change', isProvisioning: true))->toThrow(RuntimeException::class, 'The grant is no longer available for replacement.');
    $first = DB::table('resource_grants')->where('public_id', $firstId)->sole();
    $second = DB::table('resource_grants')->where('public_id', $secondId)->sole();
    expect($first->revocation_reason)->toBe('revision-change')->and($first->updated_at)->toBe($first->revoked_at)
        ->and($first->created_at)->not->toBe($first->updated_at)->and($first->revoked_by)->toBe(1)
        ->and($second->created_by)->toBe(1)->and($second->schema_version)->toBe(1)
        ->and($second->starts_at)->toBe('2026-07-12 04:15:00')->and($second->expires_at)->toBe('2039-07-12 04:15:00')
        ->and($second->source_slot)->toBe(65535)->and((int) $second->source_revision)->toBe(2)
        ->and(json_decode($second->metadata, true, flags: JSON_THROW_ON_ERROR))->toBe(['managed' => true])
        ->and($second->constraints)->toBe('{}')->and($first->metadata)->toBeNull()
        ->and($second->predicate_digest)->toBe('sha256:v1:'.hash('sha256', '{}'))
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe(3)
        ->and((int) DB::table('resource_grant_source_slots')->value('highest_applied_revision'))->toBe(2);
    $revokeAudit = collect($governance->snapshots)->last(static fn (array $snapshot): bool => $snapshot['operation'] === 'revoke');
    expect($governance->snapshots[0])->toMatchArray(['operation' => 'create', 'before' => null])
        ->and($governance->snapshots[0]['after'])->toMatchArray([
            'public_id' => $firstId, 'source_revision' => 1, 'schema_version' => 1, 'is_provisioning' => true,
        ])->and($revokeAudit['before'])->toMatchArray([
            'public_id' => $firstId, 'revoked_at' => null, 'revoked_by_public_id' => null,
        ])->and($revokeAudit['after'])->toMatchArray([
            'public_id' => $firstId, 'revoked_at' => $first->revoked_at, 'revoked_by_public_id' => PERIMETER_USER, 'revocation_reason' => 'revision-change',
        ]);
    Event::assertDispatchedTimes(ResourceGrantCreatedEvent::class, 2);
    Event::assertDispatched(ResourceGrantCreatedEvent::class, static fn (ResourceGrantCreatedEvent $event): bool => $event->publicId === $secondId && $event->organisationId === PERIMETER_ORGANISATION && $event->resourceType === 'fixture.item' && $event->action === 'read');
    Event::assertDispatchedOnce(ResourceGrantRevokedEvent::class);
    Event::assertDispatched(ResourceGrantRevokedEvent::class, static fn (ResourceGrantRevokedEvent $event): bool => $event->publicId === $firstId && $event->reason === 'revision-change' && $event->organisationId === PERIMETER_ORGANISATION && $event->resourceType === 'fixture.item' && $event->action === 'read');
});

it('inventories only live actor grants and resolves subject public keys inside Access', function (): void {
    $this->freezeTime();
    $writer = app(WriteResourceGrantAction::class);
    $actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web');
    $group = perimeterUserGroup();
    $group->members()->attach(1);
    $direct = $writer->create(proposedPerimeterGrant(), isProvisioning: true);
    $groupGrant = $writer->create(proposedPerimeterGrant([
        'subjectKind' => GrantSubjectEnum::Group, 'subject' => $group->public_id,
    ]), isProvisioning: true);
    $writer->create(proposedPerimeterGrant(['startsAt' => now()->addMinute()->toDateTimeImmutable()]), isProvisioning: true);
    $invalidSource = $writer->create(proposedPerimeterGrant([
        'source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 0, 'sourceRevision' => 1,
    ]), isProvisioning: true);
    DB::table('resource_grants')->where('public_id', $invalidSource)->update(['source' => 'unregistered']);
    DB::table('principals')->insert(['id' => PERIMETER_PRODUCT, 'type' => 'agent', 'organisation_id' => PERIMETER_ORGANISATION,
        'name' => 'Other subject', 'owner_principal_id' => PERIMETER_PERSON]);
    $writer->create(proposedPerimeterGrant(['subject' => PERIMETER_PRODUCT]), isProvisioning: true);
    $inventory = app(ResourceGrantInventoryService::class);
    $instant = now()->toDateTimeImmutable();
    $records = $inventory->forEffectiveActor($actor, 'fixture.item', $instant);

    expect($records->pluck('publicId')->all())->toBe([$direct, $groupGrant])
        ->and($records->pluck('grant.subject')->all())->toBe([PERIMETER_PERSON, $group->public_id])
        ->and($inventory->forEffectiveActor(new PerimeterActorData(PERIMETER_PERSON, PERIMETER_SIBLING, 'web'), 'fixture.item', $instant))->toBeEmpty()
        ->and($inventory->forEffectiveActor($actor, 'unknown', $instant))->toBeEmpty();

    DB::table('users')->where('id', 1)->update(['is_active' => false]);
    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant))->toBeEmpty();

    DB::table('users')->where('id', 1)->update(['is_active' => true]);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([]));
    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant))->toBeEmpty();
});

it('keeps standalone retained grant reads independent of the live perimeter', function (): void {
    $inventory = new ResourceGrantInventoryService(app(DatabaseManager::class));
    $publicId = createPerimeterGrant();
    $actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web');

    expect($inventory->find($publicId, PERIMETER_ORGANISATION)?->publicId)->toBe($publicId)
        ->and(fn () => $inventory->forEffectiveActor($actor, 'fixture.item', now()->toDateTimeImmutable()))
        ->toThrow(LogicException::class, 'Resolve live grant inventory from the container.');
});

it('rejects inconsistent actor identities before reading live inventory', function (PerimeterActorData $actor): void {
    createPerimeterGrant();
    expect(app(ResourceGrantInventoryService::class)->forEffectiveActor($actor, 'fixture.item', now()->toDateTimeImmutable()))->toBeEmpty();
})->with([
    'malformed principal' => [new PerimeterActorData('not-a-uuid', PERIMETER_ORGANISATION, 'web')],
    'malformed ceiling' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', 'not-a-uuid', true)],
    'ceiling without credential' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING)],
    'credential without ceiling' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', isCredential: true)],
]);

it('requires a current human owner where the actor-side inventory contract requires one', function (): void {
    DB::table('principals')->insert(['id' => PERIMETER_PRODUCT, 'type' => 'agent', 'organisation_id' => PERIMETER_ORGANISATION,
        'name' => 'Delegated subject', 'owner_principal_id' => PERIMETER_PERSON]);
    $publicId = createPerimeterGrant(subject: PERIMETER_PRODUCT);
    $actor = new PerimeterActorData(PERIMETER_PRODUCT, PERIMETER_ORGANISATION, 'web');
    $inventory = app(ResourceGrantInventoryService::class);
    $instant = now()->toDateTimeImmutable();
    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant)->pluck('publicId')->all())->toBe([$publicId]);

    $principal = DB::table('principals')->where('id', PERIMETER_PRODUCT);
    $principal->update(['owner_principal_id' => null]);
    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant))->toBeEmpty();

    $principal->update(['type' => 'instance_service']);
    $delegated = new PerimeterActorData(PERIMETER_PRODUCT, PERIMETER_ORGANISATION, 'web', isDelegated: true);
    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant)->pluck('publicId')->all())->toBe([$publicId])
        ->and($inventory->forEffectiveActor($delegated, 'fixture.item', $instant))->toBeEmpty();

    $principal->update(['owner_principal_id' => PERIMETER_CEILING]);
    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant))->toBeEmpty();
    DB::table('principals')->where('id', PERIMETER_CEILING)->update(['type' => 'instance_service', 'owner_principal_id' => null]);
    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant))->toBeEmpty();

    $principal->update(['owner_principal_id' => null, 'type' => 'ceiling']);
    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant))->toBeEmpty();
});

it('rechecks the actor chain in the final inventory select', function (string $principal, array $update): void {
    DB::table('users')->insert(['id' => 2, 'name' => 'Other active user']);
    DB::table('principals')->insert(['id' => PERIMETER_PRODUCT, 'type' => 'agent', 'organisation_id' => PERIMETER_ORGANISATION,
        'name' => 'Delegated subject', 'owner_principal_id' => PERIMETER_PERSON]);
    $publicId = createPerimeterGrant(subject: PERIMETER_PRODUCT);
    $actor = new PerimeterActorData(PERIMETER_PRODUCT, PERIMETER_ORGANISATION, 'web');
    $inventory = app(ResourceGrantInventoryService::class);
    $instant = now()->toDateTimeImmutable();
    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant)->pluck('publicId')->all())->toBe([$publicId]);

    $didChange = false;
    DB::connection()->beforeExecuting(static function (string $query) use ($principal, $update, &$didChange): void {
        if (! $didChange && str_starts_with(strtolower($query), 'select') && str_contains($query, 'resource_grants')) {
            $didChange = true;
            DB::table('principals')->where('id', $principal)->update($update);
        }
    });

    expect($inventory->forEffectiveActor($actor, 'fixture.item', $instant))->toBeEmpty()->and($didChange)->toBeTrue();
})->with([
    'changed owner link' => [PERIMETER_PRODUCT, ['owner_principal_id' => null]],
    'changed actor type' => [PERIMETER_PRODUCT, ['type' => 'service']],
    'changed owner user' => [PERIMETER_PERSON, ['user_id' => 2]],
]);

it('inventories retained revisions and preserves source high-water marks after pruning', function (): void {
    $writer = app(WriteResourceGrantAction::class);
    $inventory = app(ResourceGrantInventoryService::class);
    $this->travelTo(now('UTC')->setDate(2026, 12, 1)->startOfDay());
    $source = ['source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 0];
    $first = $writer->create(proposedPerimeterGrant([...$source, 'sourceRevision' => 1]), isProvisioning: true);
    $constraints = ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]];
    $secondGrant = proposedPerimeterGrant([...$source, 'sourceRevision' => 2, 'actionKey' => 'exporter', 'bundleVersion' => 2,
        'constraints' => $constraints, 'metadata' => ['imported' => true], 'startsAt' => new DateTimeImmutable('2026-12-02T03:00:00+03:00'),
        'expiresAt' => new DateTimeImmutable('2026-12-03T03:00:00+03:00'), 'scope' => new ResourceScopeData('product', PERIMETER_PRODUCT)]);
    $second = $writer->replace($first, $secondGrant, 'fixture-superseded', isProvisioning: true);
    $other = $writer->create(proposedPerimeterGrant([...$source, 'sourcePublicId' => PERIMETER_SIBLING, 'sourceRevision' => 1]), isProvisioning: true);
    DB::connection()->getPdo()->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, true);
    $history = $inventory->forSource(PERIMETER_ORGANISATION, 'fixture.import', [PERIMETER_PRODUCT]);

    expect($history->pluck('publicId')->all())->toBe([$first, $second])
        ->and($inventory->forSource(PERIMETER_ORGANISATION, 'fixture.import')->pluck('publicId')->all())->toBe([$first, $second, $other])
        ->and($inventory->forSource(PERIMETER_ORGANISATION, 'fixture.import', []))->toBeEmpty()
        ->and($history[0]->revocationReason)->toBe('fixture-superseded')
        ->and($history[0]->revokedAt?->format(DATE_ATOM))->toBe('2026-12-01T00:00:00+00:00')
        ->and($history[1]->revokedAt)->toBeNull()
        ->and($history[1]->grant->startsAt?->format(DATE_ATOM))->toBe('2026-12-02T00:00:00+00:00')
        ->and($history[1]->grant->bundleVersion)->toBe(2)
        ->and($history[1]->grant->sourceSlot)->toBe(0)
        ->and($history[1]->grant->sourceRevision)->toBe(2)
        ->and($history[1]->grant)->toEqual($secondGrant)
        ->and($inventory->find($second, PERIMETER_ORGANISATION))->toEqual($history[1])
        ->and($inventory->find($second, PERIMETER_SIBLING))->toBeNull()
        ->and($inventory->forSubjects(PERIMETER_ORGANISATION, GrantSubjectEnum::Principal, [PERIMETER_PERSON])->pluck('publicId')->all())->toBe([$first, $second, $other])
        ->and($inventory->forSubjects(PERIMETER_SIBLING, GrantSubjectEnum::Principal, [PERIMETER_PERSON]))->toBeEmpty()
        ->and($inventory->sourceSlots('fixture.import'))->toEqual([PERIMETER_PRODUCT => [0 => 2], PERIMETER_SIBLING => [0 => 1]]);

    $writer->revoke($second, PERIMETER_ORGANISATION, 'fixture-explicit-revocation');
    expect($inventory->find($second, PERIMETER_ORGANISATION)?->revocationReason)->toBe('fixture-explicit-revocation');
    config()->set('access.resource_grants.prune_days', 1);
    $this->travel(2)->days();
    Artisan::registerCommand(app(PruneResourceGrantsCommand::class));
    expect(Artisan::call('access:prune-resource-grants'))->toBe(0)
        ->and($inventory->forSource(PERIMETER_ORGANISATION, 'fixture.import', [PERIMETER_PRODUCT]))->toBeEmpty()
        ->and($inventory->sourceSlots('fixture.import', PERIMETER_PRODUCT))->toBe([PERIMETER_PRODUCT => [0 => 2]])
        ->and($writer->create($secondGrant, isProvisioning: true))->toBeNull();
});

it('fences grant inventory rows to an organisation or an explicit instance boundary', function (): void {
    $registry = app(ResourceRegistryService::class);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        ...$registry->types(),
        new ResourceTypeData('fixture.instance', 'perimeter_fixtures', 'id', null, ['read']),
    ], sources: $registry->sources, audiences: ['public']));
    $writer = app(WriteResourceGrantAction::class);
    $inventory = app(ResourceGrantInventoryService::class);
    $source = ['source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceRevision' => 1,
        'subjectKind' => GrantSubjectEnum::Audience, 'subject' => 'public'];
    $organisation = $writer->create(proposedPerimeterGrant([...$source, 'sourceSlot' => 0]), isProvisioning: true);
    $sibling = $writer->create(proposedPerimeterGrant([...$source, 'sourceSlot' => 1, 'organisationId' => PERIMETER_SIBLING]), isProvisioning: true);
    $instance = $writer->create(proposedPerimeterGrant([...$source, 'sourceSlot' => 2, 'organisationId' => null, 'resourceType' => 'fixture.instance']), isProvisioning: true);
    $instanceBoundary = ResourceGrantInventoryService::INSTANCE_BOUNDARY;
    $instanceCeiling = (string) Str::uuid7();
    DB::table('principals')->insert(['id' => $instanceCeiling, 'type' => 'ceiling', 'name' => 'Instance ceiling']);

    expect($inventory->forSource(PERIMETER_ORGANISATION, 'fixture.import')->pluck('publicId')->all())->toBe([$organisation])
        ->and($inventory->forSource(PERIMETER_SIBLING, 'fixture.import', [PERIMETER_PRODUCT])->pluck('publicId')->all())->toBe([$sibling])
        ->and($inventory->forSource($instanceBoundary, 'fixture.import')->pluck('publicId')->all())->toBe([$instance])
        ->and($inventory->find($sibling, PERIMETER_ORGANISATION))->toBeNull()
        ->and($inventory->find($instance, $instanceBoundary)?->publicId)->toBe($instance)
        ->and($inventory->forSubjects(PERIMETER_ORGANISATION, GrantSubjectEnum::Audience, ['public'])->pluck('publicId')->all())->toBe([$organisation])
        ->and($inventory->forSubjects($instanceBoundary, GrantSubjectEnum::Audience, ['public'])->pluck('publicId')->all())->toBe([$instance])
        ->and(app(CredentialCeilingService::class)->inspect($instanceCeiling, null))->toBe([])
        ->and(fn () => $inventory->forSource(null, 'fixture.import'))->toThrow(TypeError::class)
        ->and(fn () => $inventory->find($instance, null))->toThrow(TypeError::class)
        ->and(fn () => $inventory->forSubjects(null, GrantSubjectEnum::Audience, ['public']))->toThrow(TypeError::class);

    // The global maintenance read collapses all three grants to slot identities and marks.
    expect($inventory->sourceSlots('fixture.import', PERIMETER_PRODUCT))->toBe([PERIMETER_PRODUCT => [0 => 1, 1 => 1, 2 => 1]]);
});

it('round trips public subject identifiers through inventory and governance', function (): void {
    $registry = app(ResourceRegistryService::class);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService($registry->types(), audiences: ['public']));
    $group = perimeterUserGroup();
    $role = perimeterFixtureRole('inventory-role');
    $inventory = app(ResourceGrantInventoryService::class);
    $writer = app(WriteResourceGrantAction::class);
    $governance = app(ResourceGrantGovernanceContract::class);
    $governance->grantor = 1;

    if (! Schema::hasColumn('resource_grants', 'is_live')) {
        // MySQL adds an internal generated column to the row read at revoke.
        Schema::table('resource_grants', static fn (Blueprint $table) => $table->boolean('is_live')->default(true));
    }

    $grantIds = [];

    foreach ([[GrantSubjectEnum::Principal, PERIMETER_PERSON], [GrantSubjectEnum::Group, $group->public_id],
        [GrantSubjectEnum::Role, perimeterRolePublicId($role)], [GrantSubjectEnum::Audience, 'public']] as [$kind, $subject]) {
        $grant = proposedPerimeterGrant(['subjectKind' => $kind, 'subject' => $subject]);
        $publicId = $writer->create($grant, isProvisioning: true);
        $grantIds[$publicId] = $grant;
    }

    DB::connection()->getPdo()->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, true);

    foreach ($grantIds as $publicId => $grant) {
        expect($inventory->find($publicId, PERIMETER_ORGANISATION)?->grant)->toEqual($grant);
        expect($inventory->forSubjects(PERIMETER_ORGANISATION, $grant->subjectKind, [$grant->subject])->pluck('publicId')->all())->toBe([$publicId])
            ->and($inventory->forSubjects(PERIMETER_SIBLING, $grant->subjectKind, [$grant->subject]))->toBeEmpty()
            ->and($writer->revoke($publicId, PERIMETER_ORGANISATION, 'retired'))->toBeTrue();

        $snapshot = collect($governance->snapshots)->last();

        foreach ([$snapshot['before'], $snapshot['after']] as $state) {
            expect($state)->toMatchArray(['public_id' => $publicId, 'subject_kind' => $grant->subjectKind->value, 'subject' => $grant->subject,
                'created_by_public_id' => PERIMETER_USER])
                ->and(array_intersect(['id', 'principal_id', 'user_group_id', 'role_id', 'audience', 'created_by', 'revoked_by', 'is_live'], array_keys($state)))->toBe([]);
        }

        expect($snapshot['before']['revoked_by_public_id'])->toBeNull()
            ->and($snapshot['after']['revoked_by_public_id'])->toBe(PERIMETER_USER);
    }
});

it('omits user attribution when a textual product identifier is not a UUID', function (): void {
    Schema::table('users', static fn (Blueprint $table) => $table->string('public_id', 36)->nullable()->change());
    DB::table('users')->where('id', 1)->update(['public_id' => 'legacy-user-key']);
    $governance = app(ResourceGrantGovernanceContract::class);
    $governance->grantor = 1;
    createPerimeterGrant();

    expect($governance->snapshots[0]['after'])->toHaveKey('created_by_public_id', null);
});

it('filters malformed and noncanonical public subjects before binding a UUID query', function (): void {
    $grantId = createPerimeterGrant();
    $inventory = app(ResourceGrantInventoryService::class);
    $malformed = 'principal-slug';
    $noncanonical = strtoupper(PERIMETER_PERSON);

    DB::flushQueryLog();
    DB::enableQueryLog();

    try {
        $grants = $inventory->forSubjects(PERIMETER_ORGANISATION, GrantSubjectEnum::Principal, [$malformed, $noncanonical, PERIMETER_PERSON]);
        $bindings = collect(DB::getQueryLog())->pluck('bindings')->flatten()->all();

        expect($grants->pluck('publicId')->all())->toBe([$grantId])
            ->and($bindings)->toContain(PERIMETER_PERSON)
            ->and($bindings)->not->toContain($malformed)
            ->and($bindings)->not->toContain($noncanonical);
    } finally {
        DB::disableQueryLog();
    }
});

it('verifies and rebinds credential ceiling arms inside the product transaction', function (): void {
    $destination = (string) Str::uuid7();
    DB::table('principals')->insert(['id' => $destination, 'organisation_id' => PERIMETER_ORGANISATION,
        'type' => 'ceiling', 'name' => 'Replacement profile', 'owner_principal_id' => PERIMETER_PERSON]);
    $role = perimeterFixtureRole('credential-role');
    $roleId = DB::table('roles')->where('id', $role)->value('public_id');
    $constraints = [...ResourceGrantData::roleBinding($roleId), 'fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support', 'policy']]];
    $sourced = proposedPerimeterGrant(['subject' => PERIMETER_CEILING, 'constraints' => $constraints,
        'source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 7, 'sourceRevision' => 4,
        'expiresAt' => new DateTimeImmutable('2026-12-04T00:00:00Z'), 'metadata' => ['fixture' => true]]);
    $writer = app(WriteResourceGrantAction::class);
    $retiredId = createPerimeterGrant(subject: PERIMETER_CEILING);
    $writer->revoke($retiredId, PERIMETER_ORGANISATION, 'fixture-retired');
    $sourcedId = $writer->create($sourced, isProvisioning: true);
    $manualId = createPerimeterGrant(subject: PERIMETER_CEILING);
    $ceilings = app(CredentialCeilingService::class);
    $inventory = app(ResourceGrantInventoryService::class);
    $destinationGrant = createPerimeterGrant(subject: $destination);

    expect(fn () => $ceilings->rebind(PERIMETER_CEILING, $destination, PERIMETER_ORGANISATION, 'fixture-moved', true))
        ->toThrow(RuntimeException::class, 'distinct and empty')
        ->and($inventory->find($sourcedId, PERIMETER_ORGANISATION)?->revokedAt)->toBeNull()
        ->and($writer->revoke($destinationGrant, PERIMETER_ORGANISATION, 'fixture-retired'))->toBeTrue();

    DB::enableQueryLog();

    try {
        $arms = $ceilings->inspect(PERIMETER_CEILING, PERIMETER_ORGANISATION);
        expect(implode("\n", array_column(DB::getQueryLog(), 'query')))->not->toContain('access_locks', 'for update');
    } finally {
        DB::disableQueryLog();
    }

    expect(array_is_list($arms))->toBeTrue()
        ->and(array_column($arms, 'publicId'))->toBe([$sourcedId, $manualId])
        ->and(fn () => $ceilings->inspect(PERIMETER_CEILING, PERIMETER_SIBLING))->toThrow(RuntimeException::class, 'unavailable')
        ->and(fn () => $ceilings->inspect(PERIMETER_PERSON, PERIMETER_ORGANISATION))->toThrow(RuntimeException::class, 'unavailable')
        ->and(fn () => $ceilings->rebind(PERIMETER_PERSON, $destination, PERIMETER_ORGANISATION, 'fixture-moved', true))->toThrow(RuntimeException::class, 'unavailable')
        ->and(fn () => $ceilings->rebind(PERIMETER_CEILING, PERIMETER_PERSON, PERIMETER_ORGANISATION, 'fixture-moved', true))->toThrow(RuntimeException::class, 'unavailable')
        ->and(fn () => $ceilings->rebind(PERIMETER_CEILING, $destination, PERIMETER_ORGANISATION, 'fixture-moved'))->toThrow(LogicException::class, 'authenticated human grantor')
        ->and(fn () => $ceilings->rebind(PERIMETER_CEILING, PERIMETER_CEILING, PERIMETER_ORGANISATION, 'fixture-moved', true))->toThrow(RuntimeException::class, 'distinct and empty');

    $events = [];
    Event::listen([ResourceGrantRevokedEvent::class, ResourceGrantCreatedEvent::class], static function (object $event) use (&$events): void {
        $events[] = $event::class;
    });
    $governance = app(ResourceGrantGovernanceContract::class);
    $governance->shouldRefuse = true;
    expect(fn () => $ceilings->rebind(PERIMETER_CEILING, $destination, PERIMETER_ORGANISATION, 'fixture-moved', true))->toThrow(RuntimeException::class, 'fixture mirror')
        ->and($inventory->find($sourcedId, PERIMETER_ORGANISATION)?->revokedAt)->toBeNull();
    $governance->shouldRefuse = false;

    $replacements = DB::transaction(function () use ($ceilings, $inventory, $sourcedId, $destination, &$events): array {
        $replacements = $ceilings->rebind(PERIMETER_CEILING, $destination, PERIMETER_ORGANISATION, 'fixture-moved', true);
        expect($inventory->find($sourcedId, PERIMETER_ORGANISATION)?->revocationReason)->toBe('fixture-moved');
        expect($events)->toBe([]);

        return $replacements;
    });

    expect(array_column($ceilings->inspect($destination, PERIMETER_ORGANISATION), 'publicId'))->toBe($replacements)
        ->and($inventory->find($destinationGrant, PERIMETER_ORGANISATION)?->revocationReason)->toBe('fixture-retired')
        ->and($ceilings->inspect(PERIMETER_CEILING, PERIMETER_ORGANISATION))->toBe([])
        ->and($inventory->find($replacements[0], PERIMETER_ORGANISATION)?->grant)->toEqual(proposedPerimeterGrant([
            'subject' => $destination, 'constraints' => $constraints, 'source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT,
            'sourceSlot' => 7, 'sourceRevision' => 5, 'expiresAt' => $sourced->expiresAt, 'metadata' => $sourced->metadata,
        ]))->and($inventory->find($replacements[1], PERIMETER_ORGANISATION)?->grant->sourceRevision)->toBeNull()
        ->and(fn () => $ceilings->rebind(PERIMETER_CEILING, $destination, PERIMETER_ORGANISATION, 'fixture-moved', true))->toThrow(RuntimeException::class, 'distinct and empty');
    expect($events)->toBe([ResourceGrantRevokedEvent::class, ResourceGrantCreatedEvent::class, ResourceGrantRevokedEvent::class, ResourceGrantCreatedEvent::class]);
});

it('refuses to inspect a ceiling when any stored predicate witness changes', function (string $witness): void {
    $publicId = createPerimeterGrant(['fixture.area' => ['version' => 1, 'operator' => 'equals', 'value' => 'support']], subject: PERIMETER_CEILING);
    $grant = DB::table('resource_grants')->where('public_id', $publicId);
    $term = DB::table('resource_grant_terms')->where('grant_id', $grant->value('id'));

    match ($witness) {
        'schema_version', 'term_count' => $grant->update([$witness => 2]),
        'predicate_digest' => $grant->update([$witness => str_repeat('0', 64)]),
        'missing term' => $term->delete(),
        'altered term' => $term->update(['value_text' => 'policy']),
    };

    expect(fn () => app(CredentialCeilingService::class)->inspect(PERIMETER_CEILING, PERIMETER_ORGANISATION))
        ->toThrow(RuntimeException::class, 'no longer match');
})->with(['schema_version', 'term_count', 'predicate_digest', 'missing term', 'altered term']);

it('verifies numeric ceiling terms using their stored precision', function (): void {
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('fixture.amount', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
            'amount' => new ResourceAttributeData('id', 'decimal', ['equals']),
        ]),
    ]));
    $constraints = ['amount' => ['version' => 1, 'operator' => 'equals', 'value' => '123.450']];
    $publicId = createPerimeterGrant($constraints, type: 'fixture.amount', subject: PERIMETER_CEILING);
    $ceilings = app(CredentialCeilingService::class);
    $inspected = $ceilings->inspect(PERIMETER_CEILING, PERIMETER_ORGANISATION)[0]->grant->constraints;
    expect($inspected)->toEqual($constraints)->and($inspected['amount']['value'])->toBe('123.450');

    $grantId = DB::table('resource_grants')->where('public_id', $publicId)->value('id');
    DB::table('resource_grant_terms')->where('grant_id', $grantId)->update(['value_decimal' => '123.451']);
    expect(fn () => $ceilings->inspect(PERIMETER_CEILING, PERIMETER_ORGANISATION))->toThrow(RuntimeException::class, 'no longer match');
});

it('validates source slots, reason names and grants scoped to a team', function (): void {
    $writer = app(WriteResourceGrantAction::class);
    $sourceGrant = proposedPerimeterGrant([
        'source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 0, 'sourceRevision' => 1,
    ]);
    $identity = $writer->create($sourceGrant, isProvisioning: true);
    expect($identity)->not->toBeNull()
        ->and(fn () => $writer->revoke($identity, PERIMETER_ORGANISATION, 'Free form reason'))->toThrow(InvalidArgumentException::class, 'Invalid registered resource name.')
        ->and(fn () => $writer->replace($identity, proposedPerimeterGrant(), 'replaced'))->toThrow(LogicException::class, 'authenticated human grantor')
        ->and(DB::table('resource_grants')->where('public_id', $identity)->value('revoked_at'))->toBeNull();

    $role = perimeterFixtureRole('sibling', PERIMETER_SIBLING);
    $roleGrant = proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Role, 'subject' => perimeterRolePublicId($role)]);
    expect(fn () => $writer->create($roleGrant, isProvisioning: true))->toThrow(InvalidArgumentException::class, 'Invalid grant role.');
    DB::table('roles')->where('id', $role)->update(['organisation_id' => null]);
    expect($writer->create($roleGrant, isProvisioning: true))->not->toBeNull();
    $instanceGrant = proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Role, 'subject' => perimeterRolePublicId($role), 'organisationId' => null]);
    expect(fn () => $writer->create($instanceGrant, isProvisioning: true))
        ->toThrow(InvalidArgumentException::class, 'Invalid registered grant action, boundary or scope.');
    config()->set('permission.teams', false);
    DB::table('roles')->where('id', $role)->update(['organisation_id' => PERIMETER_SIBLING]);
    expect($writer->create($roleGrant, isProvisioning: true))->not->toBeNull();

    DB::table('perimeter_fixtures')->where('id', 4)->update(['product_id' => PERIMETER_SIBLING]);
    $siblingGrant = proposedPerimeterGrant(['scope' => new ResourceScopeData('product', PERIMETER_SIBLING)]);
    expect(fn () => $writer->create($siblingGrant, isProvisioning: true))
        ->toThrow(InvalidArgumentException::class, 'Grant scope does not exist in this boundary.');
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

it('guards direct hydration and refresh as well as ORM terminal operations', function (): void {
    $model = new PerimeterFixtureModel;
    expect($model->fresh())->toBeNull()->and($model->refresh())->toBe($model)
        ->and(fn () => PerimeterFixtureModel::query()->getModels())->toThrow(PerimeterMissingException::class)
        ->and(fn () => PerimeterFixtureModel::query()->forPerimeter(perimeterRequest('fixture.added'))->get())->toThrow(PerimeterMissingException::class)
        ->and(fn () => PerimeterFixtureModel::query()->forPerimeter(perimeterRequest('unknown'))->get())->toThrow(PerimeterMissingException::class);
    $anonymous = new PerimeterFixtureModel;
    $anonymous->exists = true;
    expect(fn () => $anonymous->refresh())->toThrow(PerimeterMissingException::class);

    $grant = createPerimeterGrant();
    $authorized = PerimeterFixtureModel::query()->forPerimeter(perimeterRequest())->whereKey(1)->getModels()[0];
    DB::table('perimeter_fixtures')->where('id', 1)->update(['area' => 'changed']);
    $authorized->setRelation('disallowed', collect(['stale']));
    expect($authorized->refreshForUpdate())->toBe($authorized)->and($authorized->getAttribute('area'))->toBe('changed')
        ->and($authorized->getOriginal('area'))->toBe('changed')
        ->and($authorized->getRelations())->toBe([])
        ->and($authorized->fresh([])?->getKey())->toBe(1);

    app(WriteResourceGrantAction::class)->revoke($grant, PERIMETER_ORGANISATION, 'removed');
    expect(fn () => $authorized->refresh())->toThrow(ModelNotFoundException::class)
        ->and($authorized->getAttributes())->toBe([])
        ->and($authorized->getRawOriginal())->toBe([]);
});

it('preserves fresh relationship arguments and validates the builder on reloading', function (): void {
    createPerimeterGrant();
    $request = perimeterRequest();
    $authorized = PerimeterFixtureModel::query()->forPerimeter($request)->whereKey(1)->sole();
    $reloaded = $authorized->fresh('fixtureUser', 3);
    expect($reloaded->relationLoaded('fixtureUser'))->toBeTrue()
        ->and($reloaded->getRelation('fixtureUser')->getKey())->toBe(1)
        ->and($authorized->fresh(['fixtureUser'])->relationLoaded('fixtureUser'))->toBeTrue();
    $unguardedReload = new class extends Model
    {
        use GuardsResourcePerimeterTrait;

        public function newQuery()
        {
            return SpatieUser::query();
        }
    };
    $unguardedReload->exists = true;
    $unguardedReload->rememberPerimeter($request);
    expect(fn () => $unguardedReload->fresh())->toThrow(PerimeterMissingException::class, 'needs a protected builder');
});

it('uses a row lock only for an explicitly locked reload', function (): void {
    createPerimeterGrant();
    $request = perimeterRequest();
    $row = PerimeterFixtureModel::query()->forPerimeter($request)->whereKey(1)->sole();
    $connection = DB::connection();
    $priorGrammar = $connection->getQueryGrammar();

    if ($connection->getDriverName() === 'sqlite') {
        $connection->setQueryGrammar(new class($connection) extends SQLiteGrammar
        {
            protected function compileLock(SqlBuilder $query, $value)
            {
                return $value === true ? '/* row lock requested */' : '';
            }
        });
    }

    $queries = [];
    DB::listen(static function ($event) use (&$queries): void {
        if (str_contains($event->sql, 'access_authorized')) {
            $queries[] = str_contains($event->sql, 'row lock requested') || str_ends_with($event->sql, 'for update');
        }
    });

    try {
        $row->refresh();
        $row->refreshForUpdate();
        expect($queries)->toBe([false, true]);
    } finally {
        $connection->setQueryGrammar($priorGrammar);
    }
});

it('hydrates a directly constructed perimeter builder on the primary and groups caller filters', function (): void {
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'operator' => 'equals', 'value' => 'support']]);
    $model = new PerimeterFixtureModel;
    $builder = new PerimeterBuilder(DB::connection()->query(), $model);
    $builder->forPerimeter(perimeterRequest())->whereKey(2)->orWhere($model->getQualifiedKeyName(), '>', 0);
    $scoped = $builder->toBase();

    expect($scoped->useWritePdo)->toBeTrue()
        ->and($scoped->toSql())->toContain(
            $scoped->getGrammar()->wrap('access_authorized.record_key').' = '.$scoped->getGrammar()->wrap('perimeter_fixtures.id'),
            $scoped->getGrammar()->wrap('access_authorized.boundary_key').' = '.$scoped->getGrammar()->wrap('perimeter_fixtures.organisation_id'),
        )
        ->and(array_map(static fn (Model $row): int => (int) $row->getKey(), $builder->getModels()))->toBe([1]);
});

it('rejects native bulk mutations on protected builders before the database sees them', function (string $operation, array $arguments): void {
    createPerimeterGrant();
    expect(fn () => PerimeterFixtureModel::query()->forPerimeter(perimeterRequest())->{$operation}(...$arguments))
        ->toThrow(PerimeterMissingException::class);
    expect(DB::table('perimeter_fixtures')->count())->toBe(4);
})->with([
    ['insert', [['id' => 99]]], ['insertGetId', [['id' => 99]]], ['insertOrIgnore', [['id' => 99]]],
    ['insertOrIgnoreReturning', [['id' => 99]]], ['INSERT', [['id' => 99]]],
    ['insertUsing', [['id'], static fn ($query) => $query->selectRaw('99')]],
    ['insertOrIgnoreUsing', [['id'], static fn ($query) => $query->selectRaw('99')]], ['truncate', []],
    ['updateFrom', [['area' => 'hidden']]],
    ['updateOrInsert', [['id' => 1], ['area' => 'hidden']]], ['upsert', [[['id' => 1]], 'id']],
    ['delete', []], ['forceDelete', []], ['increment', ['id']], ['decrement', ['id']], ['update', [['area' => 'leak']]],
]);

it('allows authorized maintenance within its exact boundary only and rolls it back if auditing fails', function (): void {
    $service = app(ResourceMaintenanceService::class);
    $governance = app(ResourceGrantGovernanceContract::class);
    $reason = BypassReasonEnum::cases()[0];
    $shouldNotRun = static function (): never {
        throw new LogicException('Unauthorized callback ran.');
    };
    expect(fn () => $service->withoutPerimeter('missing', PERIMETER_ORGANISATION, $reason, $shouldNotRun))->toThrow(PerimeterMissingException::class)
        ->and(fn () => $service->withoutPerimeter('fixture.item', null, $reason, $shouldNotRun))->toThrow(PerimeterMissingException::class);
    $ids = [];
    $service->withoutPerimeter('fixture.item', PERIMETER_ORGANISATION, $reason, function (SqlBuilder $records) use (&$ids): void {
        expect(DB::transactionLevel())->toBeGreaterThan(0)->and($records->useWritePdo)->toBeTrue()
            ->and(DB::table('perimeter_audit_fixtures')->where('operation', 'bypass')->count())->toBe(1);
        $ids = $records->where('id', 2)->orWhere('id', 4)->pluck('id')->all();
    });
    expect($ids)->toBe([2])->and($governance->authorizations)->toBe(['bypass-'.$reason->value])
        ->and($governance->snapshots[0]['after'])->toBe([
            'organisation_id' => PERIMETER_ORGANISATION, 'resource_type' => 'fixture.item', 'reason' => $reason->value,
        ]);
    app(ResourceGrantGovernanceContract::class)->shouldRefuse = true;
    expect(fn () => $service->withoutPerimeter('fixture.item', PERIMETER_ORGANISATION, $reason, $shouldNotRun))
        ->toThrow(RuntimeException::class, 'The fixture mirror is unavailable.')
        ->and(DB::table('perimeter_audit_fixtures')->where('operation', 'bypass')->count())->toBe(1);

    app(ResourceGrantGovernanceContract::class)->shouldRefuse = false;
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('instance.audit', 'perimeter_fixtures', 'id', null, ['read']),
    ]));
    $service = app(ResourceMaintenanceService::class);
    expect(fn () => $service->withoutPerimeter('instance.audit', PERIMETER_ORGANISATION, $reason, $shouldNotRun))->toThrow(PerimeterMissingException::class);
    $service->withoutPerimeter('instance.audit', null, $reason, static function (SqlBuilder $records): void {
        expect($records->orderBy('id')->pluck('id')->all())->toBe([1, 2, 3, 4]);
    });
});

it('prunes only retained grants and terms and audits in the same transaction', function (): void {
    Artisan::registerCommand(app(PruneResourceGrantsCommand::class));
    config()->set('access.resource_grants.prune_days', 30);
    $this->travelTo(now('UTC')->setDate(2026, 6, 1)->setTime(12, 0));
    $boundary = now('UTC')->subDays(30)->format('Y-m-d H:i:s');
    $previous = now('UTC')->subDays(31)->format('Y-m-d H:i:s');
    $retained = now('UTC')->subDays(29)->format('Y-m-d H:i:s');
    $identityByState = [];

    foreach ([
        'revoked-at-boundary' => ['revoked_at' => $boundary], 'expired-at-boundary' => ['expires_at' => $boundary],
        'recently-revoked' => ['revoked_at' => $retained, 'expires_at' => $previous],
        'recently-expired' => ['expires_at' => $retained], 'active' => [],
    ] as $state => $patch) {
        $identity = createPerimeterGrant();
        $identityByState[$state] = $identity;

        if ($patch !== []) {
            DB::table('resource_grants')->where('public_id', $identity)->update($patch);
        }
    }

    expect(Artisan::call('access:prune-resource-grants', ['--dry-run' => true]))->toBe(0)
        ->and(trim(Artisan::output()))->toBe('2')
        ->and(DB::table('resource_grants')->count())->toBe(5)
        ->and(DB::table('perimeter_audit_fixtures')->where('operation', 'prune')->count())->toBe(0);
    app(ResourceGrantGovernanceContract::class)->shouldRefuse = true;
    expect(fn () => Artisan::call('access:prune-resource-grants'))->toThrow(RuntimeException::class, 'The fixture mirror is unavailable.')
        ->and(DB::table('resource_grants')->count())->toBe(5);
    app(ResourceGrantGovernanceContract::class)->shouldRefuse = false;
    $previousVersion = DB::table('access_locks')->where('name', 'super_admin')->value('version');
    expect(Artisan::call('access:prune-resource-grants'))->toBe(0)
        ->and(DB::table('resource_grants')->pluck('public_id')->all())->toEqualCanonicalizing([
            $identityByState['recently-revoked'], $identityByState['recently-expired'], $identityByState['active'],
        ])
        ->and(DB::table('resource_grant_terms')->count())->toBe(3)
        ->and(DB::table('perimeter_audit_fixtures')->where('operation', 'prune')->count())->toBe(2)
        ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe((int) $previousVersion + 1);
});

it('retains the rest of the batch when pruning can no longer record its audit', function (): void {
    Artisan::registerCommand(app(PruneResourceGrantsCommand::class));
    createPerimeterGrant();
    $template = (array) DB::table('resource_grants')->sole();
    unset($template['id'], $template['is_live']);
    $template['expires_at'] = '2000-01-01 00:00:00';
    DB::table('resource_grants')->update(['expires_at' => $template['expires_at']]);
    $batch = [];

    foreach (range(1, 100) as $position) {
        $batch[] = [...$template, 'public_id' => (string) Str::uuid7()];
    }

    DB::table('resource_grants')->insert($batch);
    $last = $batch[99]['public_id'];
    $audit = Mockery::mock(ResourceGrantGovernanceContract::class);
    $audit->shouldReceive('record')->withArgs(static fn ($connection, string $operation, ?array $before): bool => $operation === 'prune' && $before['public_id'] === $last)->once()->andThrow(new RuntimeException('Mirror paused.'));
    $audit->shouldReceive('record')->withArgs(static fn ($connection, string $operation, ?array $before): bool => $operation === 'prune' && $before['public_id'] !== $last)->times(100);
    $this->app->instance(ResourceGrantGovernanceContract::class, $audit);
    expect(fn () => Artisan::call('access:prune-resource-grants'))->toThrow(RuntimeException::class, 'Mirror paused.')
        ->and(DB::table('resource_grants')->pluck('public_id')->all())->toBe([$last]);
});

it('does not prune resource grants from an uncommitted database view', function (): void {
    Artisan::registerCommand(app(PruneResourceGrantsCommand::class));
    DB::statement('PRAGMA read_uncommitted = 1');

    try {
        expect(fn () => Artisan::call('access:prune-resource-grants'))->toThrow(LogicException::class, 'could read uncommitted changes');
    } finally {
        DB::statement('PRAGMA read_uncommitted = 0');
    }
})->skip(fn () => DB::connection()->getDriverName() !== 'sqlite', 'SQLite isolation flag only');

it('activates a future registry with a matching compare-and-swap and never rolls it back', function (): void {
    $types = app(ResourceRegistryService::class)->types();
    expect(fn () => app(ActivateResourcePolicyAction::class)->execute(1))->toThrow(RuntimeException::class, 'The resource registry revision is stale or already active.');
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService($types, revision: 3));
    $activation = app(ActivateResourcePolicyAction::class);
    expect(fn () => $activation->execute(2))->toThrow(RuntimeException::class, 'The resource registry revision is stale or already active.');
    app(ResourceGrantGovernanceContract::class)->shouldRefuse = true;
    expect(fn () => $activation->execute(1))->toThrow(RuntimeException::class, 'The fixture mirror is unavailable.')
        ->and((int) DB::table('resource_grant_registry')->value('revision'))->toBe(1)
        ->and(perimeterEpoch('registry', 'revision', 1))->toBe(0);
    app(ResourceGrantGovernanceContract::class)->shouldRefuse = false;
    $priorVersion = (int) DB::table('access_locks')->where('name', 'super_admin')->value('version');
    $activation->execute(1);
    expect((int) DB::table('resource_grant_registry')->value('revision'))->toBe(3)
        ->and(perimeterEpoch('registry', 'revision', 1))->toBe(1)
        ->and(DB::table('perimeter_audit_fixtures')->where('operation', 'activate-registry')->count())->toBe(1)
        ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($priorVersion + 1);
    $audit = app(ResourceGrantGovernanceContract::class);
    expect($audit->authorizations)->toBe(array_fill(0, 4, 'activate-registry'))
        ->and($audit->snapshots[0]['before'])->toBe(['revision' => 1])
        ->and($audit->snapshots[0]['after'])->toBe(['revision' => 3]);
});

it('refuses registry activation, grant mutations and maintenance in an uncommitted view', function (): void {
    $service = app(ResourceMaintenanceService::class);
    $activation = app(ActivateResourcePolicyAction::class);
    $writer = app(WriteResourceGrantAction::class);
    $group = perimeterUserGroup();
    $this->app->instance(ResourceRoleDelegationContract::class, Mockery::mock(ResourceRoleDelegationContract::class));
    $groups = app(WriteResourceGroupAction::class);
    DB::statement('PRAGMA read_uncommitted = 1');
    $error = 'could read uncommitted changes';

    try {
        expect(fn () => $writer->create(proposedPerimeterGrant(), isProvisioning: true))->toThrow(LogicException::class, $error)
            ->and(fn () => $activation->execute(1))->toThrow(LogicException::class, $error)
            ->and(fn () => $groups->delete($group))->toThrow(LogicException::class, $error)
            ->and(fn () => $service->withoutPerimeter('fixture.item', PERIMETER_ORGANISATION, BypassReasonEnum::cases()[0], static fn () => null))
            ->toThrow(LogicException::class, $error);
    } finally {
        DB::statement('PRAGMA read_uncommitted = 0');
    }
})->skip(fn () => DB::connection()->getDriverName() !== 'sqlite', 'SQLite isolation flag only');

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
    $this->freezeSecond();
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
    $witness = DB::table('perimeter_keys');

    foreach ([
        ['expires_at' => now('UTC')->format('Y-m-d H:i:s')], ['ceiling_version' => 4], ['public_id' => PERIMETER_PRODUCT],
        ['ceiling_principal_id' => PERIMETER_PERSON], ['organisation_id' => PERIMETER_SIBLING],
    ] as $invalid) {
        $witness->update($invalid);
        expect((clone $compiled)->where('record_key', 1)->exists())->toBeFalse();
        $witness->update([
            'public_id' => $key, 'organisation_id' => PERIMETER_ORGANISATION,
            'ceiling_principal_id' => PERIMETER_CEILING, 'ceiling_version' => 3, 'expires_at' => null,
        ]);
    }

    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(
        PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING, true, true,
        localCredential: new ResourceCredentialWitnessData('perimeter_keys', $key, 3, organisationColumn: null),
    );
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
    DB::table('perimeter_keys')->where('public_id', $key)->update(['revoked_at' => now('UTC')]);
    expect($compiled->where('record_key', 1)->exists())->toBeFalse();
});

it('intersects a role-bound credential with the selected live role policy', function (): void {
    $roleUuid = (string) Str::uuid7();
    $role = DB::table('roles')->insertGetId(['name' => 'limited-reader', 'guard_name' => 'web', 'public_id' => $roleUuid, 'organisation_id' => PERIMETER_ORGANISATION]);
    createPerimeterGrant();
    $roleGrant = app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Role, perimeterRolePublicId($role), PERIMETER_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow,
        ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]],
    ), isProvisioning: true);
    $ceilingGrant = createPerimeterGrant(ResourceGrantData::roleBinding($roleUuid), subject: PERIMETER_CEILING);
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING, true, true);
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeTrue()->and($evaluator->allows(perimeterRequest(), 2))->toBeFalse();
    $terms = DB::table('resource_grant_terms')->where('grant_id', DB::table('resource_grants')->where('public_id', $ceilingGrant)->value('id'));
    $terms->update(['value_uuid' => PERIMETER_PRODUCT]);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeFalse();
    $terms->update(['value_uuid' => $roleUuid]);
    $candidate = DB::table('resource_grants')->where('public_id', $roleGrant);
    $candidate->update(['scope_kind' => 'product', 'scope_public_id' => PERIMETER_SIBLING]);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeFalse();
    $candidate->update(['scope_kind' => 'boundary', 'scope_public_id' => null, 'source' => 'fixture.unapproved',
        'source_public_id' => PERIMETER_PRODUCT, 'source_slot' => 2, 'source_revision' => 1]);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeFalse();
    $candidate->update(['source' => 'manual', 'source_public_id' => null, 'source_slot' => null, 'source_revision' => null]);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeTrue();
    $reservedDeny = app(WriteResourceGrantAction::class)->create(proposedPerimeterGrant([
        'subjectKind' => GrantSubjectEnum::Role, 'subject' => perimeterRolePublicId($role),
    ]), isProvisioning: true);
    DB::table('resource_grants')->where('public_id', $reservedDeny)
        ->update(['effect' => 'deny', 'scope_kind' => 'product', 'scope_public_id' => PERIMETER_SIBLING]);
    expect($evaluator->allows(perimeterRequest(), 1))->toBeFalse();
    app(WriteResourceGrantAction::class)->revoke($reservedDeny, PERIMETER_ORGANISATION, 'invalid-effect');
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
        ['item_id' => 1, 'organisation_id' => PERIMETER_SIBLING, 'field_name' => 'title'],
    ]);
    $previous = app(ResourceRegistryService::class);
    $fieldModel = new class extends Model
    {
        use GuardsResourcePerimeterTrait;

        protected $table = 'perimeter_fields';

        protected $primaryKey = 'item_id';
    };
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        ...$previous->types(),
        new ResourceTypeData('fixture.field', 'perimeter_fields', 'item_id', 'organisation_id', ['read'],
            attributes: ['fixture.fields' => new ResourceAttributeData('field_name', 'text', ['equals'])],
            model: $fieldModel::class, fieldColumn: 'field_name', parentType: 'fixture.item'),
    ]));
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    createPerimeterGrant(['fixture.fields' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['title']]], type: 'fixture.field');
    $evaluator = app(PerimeterEvaluatorService::class);
    $fields = $fieldModel->newQuery()->forPerimeter(perimeterRequest('fixture.field'))->where('item_id', 1);
    $grammar = $fieldModel->getConnection()->getQueryGrammar();
    expect($evaluator->fieldsFor(perimeterRequest('fixture.field'), 1))->toBe(['title'])
        ->and($evaluator->fieldsFor(perimeterRequest('fixture.field'), 2))->toBe([])
        ->and($evaluator->orderedKeys(perimeterRequest('fixture.field'), null, 2))->toBe([])
        ->and($fields->toSql())->toContain($grammar->wrap('access_authorized.field_key').' = '.$grammar->wrap('perimeter_fields.field_name'))
        ->and($fields->pluck('field_name')->all())->toBe(['title']);
});

it('requires a registered one-hop parent with the requested action before revealing any fields', function (string $parentType): void {
    $resources = app(ResourceRegistryService::class)->types();
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        ...$resources,
        new ResourceTypeData('fixture.parent-chain', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], parentType: 'fixture.item'),
        new ResourceTypeData('fixture.write-parent', 'perimeter_fixtures', 'id', 'organisation_id', ['export']),
        new ResourceTypeData('fixture.child-field', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], fieldColumn: 'area', parentType: $parentType),
    ]));
    createPerimeterGrant();
    createPerimeterGrant(type: 'fixture.parent-chain');
    createPerimeterGrant(type: 'fixture.child-field');
    expect(app(PerimeterEvaluatorService::class)->fieldsFor(perimeterRequest('fixture.child-field'), 1))->toBe([]);
})->with(['unknown-parent', 'fixture.parent-chain', 'fixture.write-parent']);

it('composes a public equality compiler with its bound witness and tenant boundary', function (): void {
    $compiler = new class implements ResourceConstraintCompilerContract
    {
        public function constrain(SqlBuilder $predicate, string $operator, string $candidateColumn, string $operandColumn): void
        {
            expect($operator)->toBe('equals');
            $matching = $predicate->getConnection()->table('perimeter_fixtures as witness')->select('witness.id')
                ->whereColumn('witness.product_id', $operandColumn)->where('witness.area', 'support');
            $predicate->whereIn($candidateColumn, $matching);
        }
    };
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('fixture.witness', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
            'fixture.witness' => new ResourceAttributeData('id', 'uuid', ['equals'], compiler: $compiler),
        ]),
    ]));
    createPerimeterGrant(['fixture.witness' => ['version' => 1, 'operator' => 'equals', 'value' => PERIMETER_PRODUCT]], type: 'fixture.witness');
    $query = app(PerimeterEvaluatorService::class)->constraintFor(perimeterRequest('fixture.witness'))->query();
    expect($query->where('access_authorized.boundary_key', PERIMETER_ORGANISATION)->pluck('access_authorized.record_key')->all())->toBe([1]);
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

it('evaluates a registered operator against probable positives, near misses and nulls', function (string $attribute, string $operator, mixed $operand, array $expected): void {
    DB::table('perimeter_fixtures')->insert([
        ['id' => 5, 'organisation_id' => PERIMETER_ORGANISATION, 'product_id' => PERIMETER_PRODUCT, 'area' => 'support', 'path' => null, 'visibility' => 'public'],
        ['id' => 6, 'organisation_id' => PERIMETER_ORGANISATION, 'product_id' => PERIMETER_PRODUCT, 'area' => 'support', 'path' => ' ', 'visibility' => 'restricted'],
        ['id' => 7, 'organisation_id' => PERIMETER_ORGANISATION, 'product_id' => PERIMETER_PRODUCT, 'area' => 'support', 'path' => 'docs/handbook', 'visibility' => 'unknown'],
        ['id' => 8, 'organisation_id' => PERIMETER_ORGANISATION, 'product_id' => PERIMETER_PRODUCT, 'area' => 'support', 'path' => 'docs/Handbook', 'visibility' => 'restricted'],
    ]);
    $resource = new ResourceTypeData('fixture.operators', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
        'path' => new ResourceAttributeData('path', 'text', ['equals', 'not_equals', 'prefix', 'not_prefix', 'empty', 'not_empty', 'contains']),
        'rank' => new ResourceAttributeData('id', 'integer', ['less_than', 'at_or_below', 'greater_than', 'at_or_above', 'empty', 'not_empty']),
        'visibility' => new ResourceAttributeData('visibility', 'text', ['at_most', 'at_least'], order: ['public', 'internal', 'restricted']),
    ]);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([$resource]));
    $payload = ['version' => 1, 'operator' => $operator];

    if ($operand !== null) {
        $payload[$attribute === 'visibility' ? 'level' : 'value'] = $operand;
    }

    createPerimeterGrant([$attribute => $payload], type: 'fixture.operators');
    expect(app(PerimeterEvaluatorService::class)->allowsMany(perimeterRequest('fixture.operators'), range(1, 8)))->toEqualCanonicalizing($expected);
})->with([
    'case-exact equality' => ['path', 'equals', 'docs/handbook', [7]],
    'negative exact includes null' => ['path', 'not_equals', 'docs/handbook', [1, 2, 3, 5, 6, 8]],
    'path prefix compares whole segments' => ['path', 'prefix', 'docs/handbook', [2, 7]],
    'negative prefix handles null and same-length siblings' => ['path', 'not_prefix', 'docs/handbook', [1, 3, 5, 6, 8]],
    'empty considers whitespace and null' => ['path', 'empty', null, [5, 6]],
    'nonempty excludes whitespace and null' => ['path', 'not_empty', null, [1, 2, 3, 7, 8]],
    'substring includes sibling prefix' => ['path', 'contains', 'handbook', [2, 3, 7]],
    'less than the cutoff' => ['rank', 'less_than', 2, [1]],
    'at or below the cutoff' => ['rank', 'at_or_below', 2, [1, 2]],
    'greater than the cutoff' => ['rank', 'greater_than', 5, [6, 7, 8]],
    'at or above the cutoff' => ['rank', 'at_or_above', 5, [5, 6, 7, 8]],
    'empty numeric matches only null' => ['rank', 'empty', null, []],
    'nonempty numeric accepts all concrete numbers' => ['rank', 'not_empty', null, [1, 2, 3, 5, 6, 7, 8]],
    'ordinal ceiling excludes unknown and higher levels' => ['visibility', 'at_most', 'internal', [1, 2, 3, 5]],
    'ordinal floor excludes unknown and lower levels' => ['visibility', 'at_least', 'internal', [1, 2, 3, 6, 8]],
]);

it('correlates relation scopes and attributes on the same boundary and preserves branch grouping', function (): void {
    $projectA = (string) Str::uuid7();
    $projectB = (string) Str::uuid7();
    Schema::create('perimeter_relations', static function (Blueprint $table): void {
        $table->integer('record_id');
        $table->uuid('organisation_id');
        $table->uuid('project_id');
        $table->string('kind');
    });
    DB::table('perimeter_relations')->insert([
        ['record_id' => 1, 'organisation_id' => PERIMETER_ORGANISATION, 'project_id' => $projectA, 'kind' => 'work'],
        ['record_id' => 2, 'organisation_id' => PERIMETER_SIBLING, 'project_id' => $projectA, 'kind' => 'work'],
        ['record_id' => 2, 'organisation_id' => PERIMETER_ORGANISATION, 'project_id' => $projectB, 'kind' => 'work'],
        ['record_id' => 3, 'organisation_id' => PERIMETER_ORGANISATION, 'project_id' => $projectA, 'kind' => 'personal'],
        ['record_id' => 3, 'organisation_id' => PERIMETER_SIBLING, 'project_id' => $projectA, 'kind' => 'work'],
    ]);
    $relation = new ResourceRelationData('perimeter_relations', 'record_id', 'project_id', 'organisation_id');
    $resource = new ResourceTypeData('fixture.project', 'perimeter_fixtures', 'id', 'organisation_id', ['read'],
        scopes: ['project' => $relation, 'product' => 'product_id'],
        attributes: [
            'project_kind' => new ResourceAttributeData('kind', 'text', ['equals'], relation: $relation),
            'area' => new ResourceAttributeData('area', 'text', ['equals']),
        ]);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([$resource]));
    $scope = new ResourceScopeData('project', $projectA);
    $alternate = ['access.any-of' => [
        ['project_kind' => ['version' => 1, 'operator' => 'equals', 'value' => 'work'], 'area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support', 'other']]],
        ['project_kind' => ['version' => 1, 'operator' => 'equals', 'value' => 'personal'], 'area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['hidden']]],
    ]];
    $publicId = app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Principal, PERIMETER_PERSON, PERIMETER_ORGANISATION, 'fixture.project', $scope, 'read', GrantEffectEnum::Allow, $alternate,
    ), isProvisioning: true);
    $check = app(PerimeterEvaluatorService::class);
    $request = new PerimeterRequestData('fixture.project', 'read', PERIMETER_ORGANISATION, $scope);
    expect($check->allowsMany($request, [1, 2, 3, 4]))->toBe([1])
        ->and($check->allowsMany(perimeterRequest('fixture.project'), [1, 2, 3, 4]))->toBe([1])
        ->and($check->allows(new PerimeterRequestData('fixture.project', 'read', PERIMETER_ORGANISATION, new ResourceScopeData('project', $projectB)), 1))->toBeFalse()
        ->and($check->allows(new PerimeterRequestData('fixture.project', 'read', PERIMETER_ORGANISATION, new ResourceScopeData('product', PERIMETER_PERSON)), 1))->toBeFalse()
        ->and($check->allows(new PerimeterRequestData('fixture.project', 'read', PERIMETER_ORGANISATION, new ResourceScopeData('unregistered', $projectA)), 1))->toBeFalse();
    $grantId = DB::table('resource_grants')->where('public_id', $publicId)->value('id');
    DB::table('resource_grant_terms')->where('grant_id', $grantId)->where('requirement', 1)->delete();
    expect($check->allows($request, 1))->toBeFalse();
    app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Principal, PERIMETER_PERSON, PERIMETER_ORGANISATION,
        'fixture.project', $scope, 'read', GrantEffectEnum::Allow,
    ), isProvisioning: true);
    expect($check->allowsMany(perimeterRequest('fixture.project'), [1, 2, 3, 4]))->toEqualCanonicalizing([1, 3]);

    $relatedOnly = new ResourceTypeData('fixture.correlated', 'perimeter_fixtures', 'id', 'organisation_id', ['read'],
        attributes: ['project_kind' => new ResourceAttributeData('kind', 'text', ['equals'], relation: $relation)]);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([$relatedOnly]));
    DB::table('perimeter_relations')->where('record_id', 2)->where('organisation_id', PERIMETER_ORGANISATION)->update(['kind' => 'different']);
    createPerimeterGrant(['project_kind' => ['version' => 1, 'operator' => 'equals', 'value' => 'work']], type: 'fixture.correlated');
    expect(app(PerimeterEvaluatorService::class)->allowsMany(perimeterRequest('fixture.correlated'), [1, 2, 3, 4]))->toBe([1]);
});

it('applies each relation operator across the registered candidate rows', function (string $operator, ?string $operand, string $matchingValue, string $otherValue, array $expected): void {
    Schema::create('perimeter_relations', static function (Blueprint $table): void {
        $table->integer('record_id');
        $table->uuid('organisation_id');
        $table->string('value')->nullable();
    });
    DB::table('perimeter_fixtures')->insert(['id' => 5, 'organisation_id' => PERIMETER_ORGANISATION,
        'product_id' => PERIMETER_PRODUCT, 'area' => 'support', 'visibility' => 'internal']);
    DB::table('perimeter_relations')->insert([
        ['record_id' => 1, 'organisation_id' => PERIMETER_ORGANISATION, 'value' => $matchingValue],
        ['record_id' => 1, 'organisation_id' => PERIMETER_ORGANISATION, 'value' => $matchingValue],
        ['record_id' => 1, 'organisation_id' => PERIMETER_SIBLING, 'value' => $otherValue],
        ['record_id' => 2, 'organisation_id' => PERIMETER_ORGANISATION, 'value' => $matchingValue],
        ['record_id' => 2, 'organisation_id' => PERIMETER_ORGANISATION, 'value' => $otherValue],
        ['record_id' => 5, 'organisation_id' => PERIMETER_ORGANISATION, 'value' => $matchingValue],
        ['record_id' => 5, 'organisation_id' => PERIMETER_ORGANISATION, 'value' => null],
    ]);
    $relation = new ResourceRelationData('perimeter_relations', 'record_id', 'value', 'organisation_id');
    $resource = new ResourceTypeData('fixture.related-operator', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
        'related' => new ResourceAttributeData('value', 'text', ['equals', 'prefix', 'not_equals', 'not_prefix', 'at_most', 'at_least',
            'empty', 'less_than', 'at_or_below', 'greater_than', 'at_or_above'],
            order: ['basic', 'standard', 'extended'], relation: $relation),
    ]);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([$resource]));
    $payload = ['version' => 1, 'operator' => $operator];

    if ($operand !== null) {
        $operandKey = in_array($operator, ['at_most', 'at_least'], true) ? 'level' : 'value';
        $payload[$operandKey] = $operand;
    }

    createPerimeterGrant(['related' => $payload], type: 'fixture.related-operator');

    expect(app(PerimeterEvaluatorService::class)->allowsMany(perimeterRequest('fixture.related-operator'), [1, 2, 3, 5]))->toEqualCanonicalizing($expected);
})->with([
    'equality needs a matching row' => ['equals', 'docs', 'docs', 'notes', [1, 2, 5]],
    'prefix needs a matching row' => ['prefix', 'docs', 'docs/guide', 'notes', [1, 2, 5]],
    'inequality checks every row' => ['not_equals', 'docs', 'notes', 'docs', [1, 5]],
    'negative prefix checks every row' => ['not_prefix', 'docs', 'notes', 'docs/guide', [1, 5]],
    'upper bound checks every row' => ['at_most', 'standard', 'basic', 'extended', [1]],
    'lower bound checks every row' => ['at_least', 'standard', 'extended', 'basic', [1]],
    'empty checks every row' => ['empty', null, '', 'populated', [1, 5]],
    'strict upper comparison checks every row' => ['less_than', 'm', 'a', 'm', [1]],
    'inclusive upper comparison checks every row' => ['at_or_below', 'm', 'm', 'z', [1]],
    'strict lower comparison checks every row' => ['greater_than', 'm', 'z', 'm', [1]],
    'inclusive lower comparison checks every row' => ['at_or_above', 'm', 'm', 'a', [1]],
]);

it('matches only registered direct and relation resource scopes at the candidate boundary', function (): void {
    DB::table('perimeter_fixtures')->where('id', 2)->update(['product_id' => PERIMETER_SIBLING]);
    $writer = app(WriteResourceGrantAction::class);
    $directScope = new ResourceScopeData('product', PERIMETER_PRODUCT);
    $created = $writer->create(proposedPerimeterGrant(['scope' => $directScope]), isProvisioning: true);
    $authorized = app(PerimeterEvaluatorService::class);
    expect($authorized->allowsMany(perimeterRequest(), [1, 2, 3, 4]))->toEqualCanonicalizing([1, 3]);
    createPerimeterGrant();
    $narrowRequest = new PerimeterRequestData('fixture.item', 'read', PERIMETER_ORGANISATION, $directScope);
    expect($authorized->allowsMany($narrowRequest, [1, 2, 3, 4]))->toEqualCanonicalizing([1, 3]);
    $writer->revoke($created, PERIMETER_ORGANISATION, 'replaced');
    DB::table('resource_grants')->whereNull('revoked_at')->update(['scope_kind' => 'unregistered', 'scope_public_id' => PERIMETER_PRODUCT]);
    expect($authorized->allowsMany(perimeterRequest(), [1, 2, 3, 4]))->toBe([]);
});

it('denies a stored role binding without a verified credential role lane', function (): void {
    createPerimeterGrant();
    DB::table('resource_grant_terms')->update([
        'constraint_name' => 'access.role-binding', 'operator' => 'equals', 'operand_type' => 'uuid', 'value_uuid' => PERIMETER_PERSON,
    ]);
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
});

it('fails closed when a registered compiler adds no predicate or a registration has no permitted operator', function (): void {
    $compiler = new class implements ResourceConstraintCompilerContract
    {
        public function constrain(SqlBuilder $predicate, string $operator, string $candidateColumn, string $operandColumn): void {}
    };
    $types = [
        new ResourceTypeData('fixture.no-where', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
            'area' => new ResourceAttributeData('area', 'text', ['equals'], compiler: $compiler),
        ]),
        new ResourceTypeData('fixture.no-operator', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
            'area' => new ResourceAttributeData('area', 'text', []),
        ]),
    ];
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService($types));
    createPerimeterGrant(['area' => ['version' => 1, 'operator' => 'equals', 'value' => 'support']], type: 'fixture.no-where');
    createPerimeterGrant(type: 'fixture.no-operator');
    $withoutOperator = DB::table('resource_grants')->where('resource_type', 'fixture.no-operator')->value('id');
    DB::table('resource_grant_terms')->where('grant_id', $withoutOperator)->update([
        'constraint_name' => 'area', 'operator' => 'equals', 'operand_type' => 'text', 'value_text' => 'support',
    ]);
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->allows(perimeterRequest('fixture.no-where'), 1))->toBeFalse()
        ->and($evaluator->allows(perimeterRequest('fixture.no-operator'), 1))->toBeFalse();
});

it('denies when any independently verified actor lane is malformed', function (?PerimeterActorData $actor): void {
    createPerimeterGrant();
    createPerimeterGrant(subject: PERIMETER_CEILING);
    app(PerimeterActorResolverContract::class)->actor = $actor;
    $perimeter = app(PerimeterEvaluatorService::class);
    expect($perimeter->allows(perimeterRequest(), 1))->toBeFalse()
        ->and($perimeter->orderedKeys(perimeterRequest(), null, 2))->toBe([]);
})->with([
    'no authenticated actor' => [null],
    'actor comes from a different boundary' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_SIBLING, 'web')],
    'principal identity is not a UUID' => [new PerimeterActorData('invalid', PERIMETER_ORGANISATION, 'web')],
    'principal missing' => [new PerimeterActorData(PERIMETER_PRODUCT, PERIMETER_ORGANISATION, 'web')],
    'ceiling identity is not a UUID' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', 'invalid', true)],
    'credential missing ceiling' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', isCredential: true)],
    'ceiling supplied by a non-credential actor' => [new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING)],
    'principal is itself a ceiling' => [new PerimeterActorData(PERIMETER_CEILING, PERIMETER_ORGANISATION, 'web')],
]);

it('rechecks every live owner and keeps a service permit inside the human owner lane', function (): void {
    $agent = (string) Str::uuid7();
    DB::table('principals')->insert(['id' => $agent, 'organisation_id' => PERIMETER_ORGANISATION, 'type' => 'agent',
        'name' => 'Fixture agent', 'owner_principal_id' => PERIMETER_PERSON]);
    $area = ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]];
    createPerimeterGrant($area);
    createPerimeterGrant(subject: $agent);
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData($agent, PERIMETER_ORGANISATION, 'web', isDelegated: true);
    $service = app(PerimeterEvaluatorService::class);
    expect($service->allowsMany(perimeterRequest(), [1, 2, 3, 4]))->toBe([1]);
    $compiled = $service->constraintFor(perimeterRequest())->query();
    expect((clone $compiled)->exists())->toBeTrue();
    DB::table('users')->where('id', 1)->update(['is_active' => false]);
    expect((clone $compiled)->exists())->toBeFalse();
    DB::table('users')->where('id', 1)->update(['is_active' => true]);
    DB::table('principals')->where('id', PERIMETER_PERSON)->update(['deactivated_at' => now('UTC')]);
    expect((clone $compiled)->exists())->toBeFalse();
    DB::table('principals')->where('id', PERIMETER_PERSON)->update(['deactivated_at' => null]);
    DB::table('principals')->where('id', $agent)->update(['owner_principal_id' => null]);
    expect((clone $compiled)->exists())->toBeFalse()
        ->and($service->allows(perimeterRequest(), 1))->toBeFalse();
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData($agent, PERIMETER_ORGANISATION, 'web');
    expect($service->allows(perimeterRequest(), 1))->toBeFalse();

    $machine = (string) Str::uuid7();
    DB::table('principals')->insert(['id' => $machine, 'organisation_id' => PERIMETER_ORGANISATION, 'type' => 'integration',
        'name' => 'Ownerless machine']);
    createPerimeterGrant(subject: $machine);
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData($machine, PERIMETER_ORGANISATION, 'web');
    expect($service->allows(perimeterRequest(), 1))->toBeTrue();
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData($machine, PERIMETER_ORGANISATION, 'web', isDelegated: true);
    expect($service->allows(perimeterRequest(), 1))->toBeFalse();
    DB::table('principals')->where('id', $machine)->update(['owner_principal_id' => PERIMETER_PERSON]);
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData($machine, PERIMETER_ORGANISATION, 'web');
    expect($service->allows(perimeterRequest(), 1))->toBeTrue()->and($service->allows(perimeterRequest(), 2))->toBeFalse();
});

it('walks and limits every owner chain and rejects expiry at the exact instant', function (): void {
    $instant = now('UTC')->startOfSecond();
    $this->travelTo($instant);
    $principal = PERIMETER_PERSON;
    $service = app(PerimeterEvaluatorService::class);
    createPerimeterGrant();

    foreach (range(1, 8) as $depth) {
        $next = (string) Str::uuid7();
        DB::table('principals')->insert(['id' => $next, 'organisation_id' => PERIMETER_ORGANISATION, 'type' => 'service',
            'name' => 'Fixture delegate', 'owner_principal_id' => $principal, 'expires_at' => $instant->copy()->addSecond()]);
        $principal = $next;
        createPerimeterGrant(subject: $next);
        app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData($next, PERIMETER_ORGANISATION, 'web');
        expect($service->allows(perimeterRequest(), 1))->toBe($depth < 8);

        if ($depth === 7) {
            $this->travelTo($instant->copy()->addSecond());
            expect($service->allows(perimeterRequest(), 1))->toBeFalse();
            $this->travelTo($instant);
        }
    }
});

it('allows only registered actions within the requested boundary and page limits', function (): void {
    createPerimeterGrant();
    $service = app(PerimeterEvaluatorService::class);
    expect($service->allows(perimeterRequest('unknown'), 1))->toBeFalse()
        ->and($service->allows(perimeterRequest(action: 'update'), 1))->toBeFalse()
        ->and($service->allows(perimeterRequest(organisationId: null), 1))->toBeFalse()
        ->and($service->orderedKeys(perimeterRequest('unknown'), null, 2))->toBe([])
        ->and($service->orderedKeys(perimeterRequest(action: 'update'), null, 2))->toBe([])
        ->and($service->orderedKeys(perimeterRequest(organisationId: null), null, 2))->toBe([])
        ->and($service->orderedKeys(perimeterRequest(), null, 0))->toBe([])
        ->and($service->orderedKeys(perimeterRequest(), null, 501))->toBe([])
        ->and($service->orderedKeys(perimeterRequest(), null, 1))->toBe([1])
        ->and($service->orderedKeys(perimeterRequest(), 1, 1))->toBe([2])
        ->and($service->orderedKeys(perimeterRequest(), null, 500))->toBe([1, 2, 3])
        ->and($service->fieldsFor(perimeterRequest(), 1))->toBe([])
        ->and($service->fieldsFor(perimeterRequest('unknown'), 1))->toBe([]);
});

it('rejects invalid page inputs before resolving an actor and denies stored actions outside the registry', function (): void {
    $actors = Mockery::mock(PerimeterActorResolverContract::class);
    $actors->shouldNotReceive('resolve');
    $this->app->instance(PerimeterActorResolverContract::class, $actors);
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($evaluator->orderedKeys(perimeterRequest(), null, 0))->toBe([])
        ->and($evaluator->orderedKeys(perimeterRequest(), null, 501))->toBe([]);
    createPerimeterGrant();
    DB::table('resource_grants')->update(['action_key' => 'unregistered']);
    expect($evaluator->allows(perimeterRequest(action: 'unregistered'), 1))->toBeFalse();
});

it('checks live provenance by its full revision tuple and principal before matching grants', function (): void {
    Schema::create('perimeter_sources', static function (Blueprint $table): void {
        $table->uuid('public_id');
        $table->integer('slot');
        $table->integer('revision');
        $table->uuid('organisation_id');
        $table->uuid('principal_id');
    });
    $identity = (string) Str::uuid7();
    $source = ['public_id' => $identity, 'slot' => 3, 'revision' => 2, 'organisation_id' => PERIMETER_ORGANISATION, 'principal_id' => PERIMETER_PERSON];
    DB::table('perimeter_sources')->insert($source);
    $types = app(ResourceRegistryService::class)->types();
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService($types,
        sources: ['current.source' => new ResourceSourceData('perimeter_sources', principalColumn: 'principal_id')]));
    app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Principal, PERIMETER_PERSON, PERIMETER_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow,
        source: 'current.source', sourcePublicId: $identity, sourceSlot: 3, sourceRevision: 2,
    ), isProvisioning: true);
    $query = app(PerimeterEvaluatorService::class)->constraintFor(perimeterRequest())->query();
    expect((clone $query)->exists())->toBeTrue();

    foreach (['public_id' => PERIMETER_PRODUCT, 'slot' => 4, 'revision' => 3, 'organisation_id' => PERIMETER_SIBLING, 'principal_id' => PERIMETER_CEILING] as $column => $differentValue) {
        DB::table('perimeter_sources')->update([$column => $differentValue]);
        expect((clone $query)->exists())->toBeFalse();
        DB::table('perimeter_sources')->update([$column => $source[$column]]);
    }

    $currentRegistry = app(ResourceRegistryService::class);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService($currentRegistry->types(),
        sources: ['current.source' => new ResourceSourceData('perimeter_sources', organisationColumn: null, principalColumn: 'principal_id')]));
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
    DB::table('perimeter_sources')->delete();
    expect($query->exists())->toBeFalse();
    app(ResourceGrantGovernanceContract::class)->grantor = 1;
    expect(fn () => app(WriteResourceGrantAction::class)->create(proposedPerimeterGrant()))
        ->toThrow(LogicException::class, 'exceeds the grantor');
    $this->app->instance(ResourceRegistryService::class, $currentRegistry);
    DB::table('perimeter_sources')->insert($source);
    expect(app(WriteResourceGrantAction::class)->create(proposedPerimeterGrant()))->not->toBeNull();
});

it('matches only eligible action, schema, start and expiry references', function (): void {
    $instant = now('UTC')->toImmutable()->startOfSecond();
    $this->travelTo($instant);
    $grant = app(WriteResourceGrantAction::class)->create(new ResourceGrantData(
        GrantSubjectEnum::Principal, PERIMETER_PERSON, PERIMETER_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'reader', GrantEffectEnum::Allow,
        bundleVersion: 1, startsAt: $instant->copy()->addSecond(), expiresAt: $instant->copy()->addSeconds(3),
    ), isProvisioning: true);
    $service = app(PerimeterEvaluatorService::class);
    expect($service->allows(perimeterRequest(), 1))->toBeFalse();
    $this->travelTo($instant->copy()->addSecond());
    expect($service->allows(perimeterRequest(), 1))->toBeTrue()
        ->and($service->allows(perimeterRequest(action: 'export'), 1))->toBeTrue();
    $change = DB::table('resource_grants')->where('public_id', $grant);
    $change->update(['schema_version' => 2]);
    expect($service->allows(perimeterRequest(), 1))->toBeFalse();
    $change->update(['schema_version' => 1, 'action_version' => 2]);
    expect($service->allows(perimeterRequest(), 1))->toBeFalse();
    $change->update(['action_version' => 1]);
    $this->travelTo($instant->copy()->addSeconds(3));
    expect($service->allows(perimeterRequest(), 1))->toBeFalse();
});

it('stores and matches the highest registered constraint version across SQL engines', function (): void {
    $resource = new ResourceTypeData('fixture.versions', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
        'area' => new ResourceAttributeData('area', 'text', ['equals'], version: 65535),
    ]);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([$resource]));
    createPerimeterGrant(['area' => ['version' => 65535, 'mode' => 'allowlist', 'values' => ['support']]], type: 'fixture.versions');
    expect((int) DB::table('resource_grant_terms')->value('constraint_version'))->toBe(65535)
        ->and(app(PerimeterEvaluatorService::class)->allowsMany(perimeterRequest('fixture.versions'), [1, 2, 3, 4]))->toBe([1]);
});

it('resolves group and role subjects through live memberships and exact team and guard assignments', function (): void {
    $instant = now('UTC')->startOfSecond();
    $this->travelTo($instant);
    $role = perimeterFixtureRole('editor');
    $group = perimeterUserGroup();
    $writer = app(WriteResourceGrantAction::class);
    $grant = static fn (GrantSubjectEnum $subject, string $subjectId, string $area): ResourceGrantData => new ResourceGrantData(
        $subject, $subjectId, PERIMETER_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow,
        ['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => [$area]]],
    );
    $writer->create($grant(GrantSubjectEnum::Group, $group->public_id, 'support'), isProvisioning: true);
    $writer->create($grant(GrantSubjectEnum::Role, perimeterRolePublicId($role), 'policy'), isProvisioning: true);
    $service = app(PerimeterEvaluatorService::class);
    $authorized = static fn (): array => $service->allowsMany(perimeterRequest(), [1, 2, 3, 4]);
    expect($authorized())->toBe([]);
    $group->members()->attach(1, ['starts_at' => $instant->copy()->addSecond(), 'expires_at' => $instant->copy()->addSeconds(3)]);
    $group->roles()->attach($role);
    expect($authorized())->toBe([]);
    $this->travelTo($instant->copy()->addSecond());
    expect($authorized())->toEqualCanonicalizing([1, 2, 3]);
    $group->delete();
    expect($authorized())->toBe([]);
    $group->restore();
    expect($authorized())->toEqualCanonicalizing([1, 2, 3]);
    $this->travelTo($instant->copy()->addSeconds(3));
    expect($authorized())->toBe([]);

    $pivot = ['role_id' => $role, 'model_id' => 1, 'model_type' => SpatieUser::class, 'organisation_id' => PERIMETER_SIBLING];
    DB::table('model_has_roles')->insert($pivot);
    expect($authorized())->toBe([]);
    DB::table('model_has_roles')->update(['organisation_id' => PERIMETER_ORGANISATION]);
    expect($authorized())->toEqualCanonicalizing([2, 3]);
    DB::table('model_has_roles')->update(['model_type' => PerimeterRoleFixtureUser::class]);
    expect($authorized())->toBe([]);
    DB::table('model_has_roles')->update(['model_type' => SpatieUser::class]);
    DB::table('roles')->where('id', $role)->update(['guard_name' => 'api']);
    expect($authorized())->toBe([]);
    DB::table('roles')->where('id', $role)->update(['guard_name' => 'web', 'organisation_id' => PERIMETER_SIBLING]);
    expect($authorized())->toBe([]);
    DB::table('roles')->where('id', $role)->update(['organisation_id' => null, 'name' => 'super-admin']);
    expect($authorized())->toBe([]);
    DB::table('roles')->where('id', $role)->update(['name' => 'editor']);
    expect($authorized())->toEqualCanonicalizing([2, 3]);
    Schema::table('model_has_roles', static function (Blueprint $table): void {
        $table->unsignedBigInteger('registered_role_id')->nullable();
    });
    config()->set('permission.column_names.role_pivot_key', 'registered_role_id');
    expect($authorized())->toBe([]);
    DB::table('model_has_roles')->update(['registered_role_id' => $role]);
    expect($authorized())->toEqualCanonicalizing([2, 3]);
    config()->set('permission.column_names.role_pivot_key', '');
    expect($authorized())->toEqualCanonicalizing([2, 3]);
});

it('allows installation-level administrator role grants only through the instance group', function (): void {
    $principal = (string) Str::uuid7();
    DB::table('principals')->insert(['id' => $principal, 'organisation_id' => null, 'type' => 'user', 'name' => 'Installation principal', 'user_id' => 1]);
    $role = perimeterFixtureRole('super-admin', null);
    $group = perimeterUserGroup(null);
    $group->members()->attach(1);
    $group->roles()->attach($role);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        new ResourceTypeData('instance.file', 'perimeter_fixtures', 'id', null, ['read']),
    ]));
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData($principal, null, 'web');
    app(WriteResourceGrantAction::class)->create(proposedPerimeterGrant([
        'subjectKind' => GrantSubjectEnum::Role, 'subject' => perimeterRolePublicId($role), 'organisationId' => null, 'resourceType' => 'instance.file',
    ]), isProvisioning: true);
    $service = app(PerimeterEvaluatorService::class);
    $request = perimeterRequest('instance.file', organisationId: null);
    expect($service->allows($request, 1))->toBeFalse();
    $group->forceFill(['is_instance' => true])->save();
    expect($service->allows($request, 1))->toBeTrue();
    $group->forceFill(['is_instance' => false])->save();
    DB::table('roles')->where('id', $role)->update(['name' => 'editor']);
    expect($service->allows($request, 1))->toBeTrue();
});

it('denies a user activity witness on another database connection', function (): void {
    createPerimeterGrant();
    config()->set('database.connections.foreign_users', ['driver' => 'sqlite', 'database' => ':memory:']);
    $this->app->instance(ActiveUsersContract::class, new class implements ActiveUsersContract
    {
        /** @return Builder<Model> */
        public function query(): Builder
        {
            /** @var Builder<Model> */
            return (new SpatieUser)->setConnection('foreign_users')->newQuery();
        }
    });
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
    DB::purge('foreign_users');
});

it('resolves only the intersection of registered and verified audience subjects', function (): void {
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService(app(ResourceRegistryService::class)->types(), audiences: ['employees']));
    $writer = app(WriteResourceGrantAction::class);
    $writer->create(new ResourceGrantData(
        GrantSubjectEnum::Audience, 'employees', PERIMETER_ORGANISATION, 'fixture.item', new ResourceScopeData('boundary'), 'read', GrantEffectEnum::Allow,
    ), isProvisioning: true);
    $service = app(PerimeterEvaluatorService::class);
    expect($service->allows(perimeterRequest(), 1))->toBeFalse();
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', audiences: ['Employees']);
    expect($service->allows(perimeterRequest(), 1))->toBeFalse();
    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', audiences: ['employees']);
    expect($service->allows(perimeterRequest(), 1))->toBeTrue();
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService(app(ResourceRegistryService::class)->types()));
    expect(app(PerimeterEvaluatorService::class)->allows(perimeterRequest(), 1))->toBeFalse();
});

it('requires a single authorized prospective record in a primary write transaction', function (): void {
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'mode' => 'allowlist', 'values' => ['support']]]);
    $service = app(PerimeterEvaluatorService::class);
    $prospect = DB::table('perimeter_fixtures')->where('id', 1);
    expect(fn () => $service->allowsProspective(perimeterRequest(), $prospect))->toThrow(PerimeterMissingException::class, 'same write transaction');
    $before = (int) DB::table('access_locks')->where('name', 'super_admin')->value('version');
    DB::transaction(static function () use ($service, $prospect, $before): void {
        config()->set('database.connections.foreign_prospect', ['driver' => 'sqlite', 'database' => ':memory:']);
        expect(fn () => $service->allowsProspective(perimeterRequest(), DB::connection('foreign_prospect')->table('perimeter_fixtures')))
            ->toThrow(PerimeterMissingException::class, 'same write transaction');
        DB::purge('foreign_prospect');
        expect($service->allowsProspective(perimeterRequest(), $prospect))->toBeTrue()
            ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($before + 1)
            ->and($service->allowsProspective(perimeterRequest(), DB::table('perimeter_fixtures')->where('id', 2)))->toBeFalse()
            ->and($service->allowsProspective(perimeterRequest(), DB::table('perimeter_fixtures')->where('id', 4)))->toBeFalse()
            ->and($service->allowsProspective(perimeterRequest(), DB::table('perimeter_fixtures')->whereIn('id', [1, 2])))->toBeFalse()
            ->and($service->allowsProspective(perimeterRequest(), DB::table('perimeter_fixtures')->where('id', 9)))->toBeFalse();
    });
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
    config()->set('access.resource_grants.enabled', true);
    $principalEpoch = perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON);
    $ceilingEpoch = perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_CEILING);
    $eraser = app(AccessEraser::class);
    $dryRun = $eraser->erase('1', $userPublicId, AccessEraser::DELETE, organisationId: PERIMETER_ORGANISATION, dryRun: true);
    expect($dryRun->stores['resource_grants']['deleted'])->toBe(2)
        ->and(DB::table('resource_grants')->count())->toBe(2)
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe($principalEpoch)
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_CEILING))->toBe($ceilingEpoch);
    $live = $eraser->erase('1', $userPublicId, AccessEraser::DELETE, organisationId: PERIMETER_ORGANISATION);
    expect($live->stores['resource_grants']['deleted'])->toBe(2)
        ->and(DB::table('resource_grant_terms')->count())->toBe(0)
        // Each grant deletion and each principal erasure advances its subject epoch.
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe($principalEpoch + 2)
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_CEILING))->toBe($ceilingEpoch + 2)
        ->and(DB::table('perimeter_audit_fixtures')->where('operation', 'erase')->count())->toBe(2);
});

it('exports and anonymizes attribution without exposing another subject or crossing the erasure boundary', function (): void {
    $tenantGroup = perimeterUserGroup();
    $siblingGroup = perimeterUserGroup(PERIMETER_SIBLING);
    $subject = app(WriteResourceGrantAction::class)->create(proposedPerimeterGrant([
        'source' => 'fixture.import', 'sourcePublicId' => PERIMETER_PRODUCT, 'sourceSlot' => 3, 'sourceRevision' => 1,
        'metadata' => ['purpose' => 'review'],
    ]), isProvisioning: true);
    $grantForGroup = static fn (UserGroup $group): ?string => app(WriteResourceGrantAction::class)->create(proposedPerimeterGrant([
        'subjectKind' => GrantSubjectEnum::Group, 'subject' => $group->public_id, 'organisationId' => $group->organisation_id,
    ]), isProvisioning: true);
    $created = $grantForGroup($tenantGroup);
    $revoked = $grantForGroup($tenantGroup);
    $both = $grantForGroup($tenantGroup);
    $sibling = $grantForGroup($siblingGroup);
    $unrelated = $grantForGroup($tenantGroup);
    DB::table('users')->insert(['id' => 2, 'name' => 'Other grantor']);
    $timezoneLessUtc = '2026-03-04 10:11:12';
    DB::table('resource_grants')->whereIn('public_id', [$created, $both, $sibling, $subject])->update(['created_by' => 1, 'created_at' => $timezoneLessUtc]);
    DB::table('resource_grants')->where('public_id', $subject)->update([
        'updated_at' => $timezoneLessUtc, 'revoked_at' => $timezoneLessUtc, 'revocation_reason' => 'review-complete',
    ]);
    DB::table('resource_grants')->whereIn('public_id', [$revoked, $both])->update(['revoked_by' => 1, 'revoked_at' => $timezoneLessUtc]);
    DB::table('resource_grants')->where('public_id', $created)->update(['revoked_by' => 2, 'revoked_at' => $timezoneLessUtc]);
    DB::table('resource_grants')->whereIn('public_id', [$revoked, $unrelated])->update(['created_by' => 2]);
    $userPublic = (string) Str::uuid7();
    $all = app(AccessExporter::class)->export('1', $userPublic)['resource_grants']['rows'];
    $specific = app(AccessExporter::class)->export('1', $userPublic, organisationId: PERIMETER_ORGANISATION)['resource_grants']['rows'];
    expect(array_column($all, 'public_id'))->toContain($sibling)
        ->and(array_column($specific, 'public_id'))->not->toContain($sibling)
        ->and($specific)->toHaveCount(5);
    $subjectRow = collect($specific)->firstWhere('public_id', $subject);
    expect(json_decode($subjectRow['metadata'], true, flags: JSON_THROW_ON_ERROR))->toBe(['purpose' => 'review']);
    expect($subjectRow)->toBe([
        'relation' => 'subject', 'public_id' => $subject, 'organisation_id' => PERIMETER_ORGANISATION,
        'resource_type' => 'fixture.item', 'action_kind' => 'single', 'action_key' => 'read', 'action_version' => 1,
        'scope_kind' => 'boundary', 'scope_public_id' => null, 'effect' => 'allow', 'schema_version' => 1,
        'constraints' => '{}', 'metadata' => $subjectRow['metadata'],
        'source' => 'fixture.import', 'source_public_id' => PERIMETER_PRODUCT, 'source_slot' => 3, 'source_revision' => 1,
        'starts_at' => null, 'expires_at' => null, 'created_at' => '2026-03-04T10:11:12Z',
        'updated_at' => '2026-03-04T10:11:12Z', 'revoked_at' => '2026-03-04T10:11:12Z', 'revocation_reason' => 'review-complete',
    ]);
    expect(collect($specific)->where('relation', 'created')->values()->all())->toEqualCanonicalizing([
        ['public_id' => $created, 'created_at' => '2026-03-04T10:11:12Z', 'relation' => 'created'],
        ['public_id' => $both, 'created_at' => '2026-03-04T10:11:12Z', 'relation' => 'created'],
    ]);
    expect(collect($specific)->where('relation', 'revoked')->values()->all())->toEqualCanonicalizing([
        ['public_id' => $revoked, 'revoked_at' => '2026-03-04T10:11:12Z', 'relation' => 'revoked'],
        ['public_id' => $both, 'revoked_at' => '2026-03-04T10:11:12Z', 'relation' => 'revoked'],
    ]);

    $eraser = app(AccessEraser::class);
    $lockVersion = (int) DB::table('access_locks')->where('name', 'super_admin')->value('version');
    $plan = $eraser->erase('1', $userPublic, AccessEraser::DELETE, organisationId: PERIMETER_ORGANISATION, dryRun: true);
    expect($plan->stores['resource_grants'])->toMatchArray(['deleted' => 1, 'anonymised' => 3])
        ->and($plan->stores['resource_grant_terms']['deleted'])->toBe(1)
        ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($lockVersion);
    app(ResourceGrantGovernanceContract::class)->shouldRefuse = true;
    expect(fn () => $eraser->erase('1', $userPublic, AccessEraser::DELETE, organisationId: PERIMETER_ORGANISATION))
        ->toThrow(RuntimeException::class, 'The fixture mirror is unavailable.')
        ->and(DB::table('resource_grants')->count())->toBe(6);
    app(ResourceGrantGovernanceContract::class)->shouldRefuse = false;
    $chunks = [];
    DB::listen(static function ($query) use (&$chunks): void {
        if (str_starts_with($query->sql, 'select') && str_contains($query->sql, 'resource_grants') && str_contains($query->sql, 'limit')) {
            preg_match('/\blimit\s+(\d+)/', $query->sql, $matches);
            $chunks[] = (int) ($matches[1] ?? 0);
        }
    });
    $report = $eraser->erase('1', $userPublic, AccessEraser::DELETE, organisationId: PERIMETER_ORGANISATION);
    $erasureChunks = $chunks;
    expect($report->stores['resource_grants'])->toMatchArray(['deleted' => 1, 'anonymised' => 3])
        ->and($report->stores['resource_grant_terms']['deleted'])->toBe(1)
        ->and(DB::table('resource_grants')->where('organisation_id', PERIMETER_ORGANISATION)->where('created_by', 1)->count())->toBe(0)
        ->and(DB::table('resource_grants')->where('organisation_id', PERIMETER_ORGANISATION)->where('revoked_by', 1)->count())->toBe(0)
        ->and(DB::table('resource_grants')->where('public_id', $revoked)->value('created_by'))->toBe(2)
        ->and(DB::table('resource_grants')->where('public_id', $created)->value('revoked_by'))->toBe(2)
        ->and(DB::table('resource_grants')->where('public_id', $sibling)->value('created_by'))->toBe(1)
        ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($lockVersion + 1)
        ->and($erasureChunks)->toBe([100]);
    $erasure = collect(app(ResourceGrantGovernanceContract::class)->snapshots)->firstWhere('operation', 'erase');
    expect($erasure['before'])->toBe([
        'public_id' => $subject, 'organisation_id' => PERIMETER_ORGANISATION, 'source' => 'fixture.import',
        'source_public_id' => PERIMETER_PRODUCT, 'source_slot' => 3,
    ])->and($eraser->erase('1', $userPublic, AccessEraser::DELETE, organisationId: PERIMETER_ORGANISATION)->stores['resource_grants']['deleted'])->toBe(0);
});

it('rolls back principal narrowing, descendant epochs and mirror writes together', function (DeactivationReasonEnum $reason): void {
    $directory = app(PrincipalDirectoryContract::class);
    $principal = Principal::query()->findOrFail(PERIMETER_PERSON);
    $ceiling = Principal::query()->findOrFail(PERIMETER_CEILING);
    $inactive = $directory->createService('service', PERIMETER_ORGANISATION, 'Already inactive', $ceiling);
    $directory->deactivate($inactive, DeactivationReasonEnum::Admin);
    config()->set('access.resource_grants.enabled', true);
    $this->travelTo(now('UTC')->startOfSecond());
    $cutoff = now('UTC')->toIso8601ZuluString();
    $priorVersion = (int) DB::table('access_locks')->where('name', 'super_admin')->value('version');
    $agent = $directory->createService('agent', PERIMETER_ORGANISATION, 'Nested agent', $ceiling);
    $lockVersion = $priorVersion + 1;
    expect((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($lockVersion);
    $shouldFail = true;
    $hook = Mockery::mock(PrincipalNarrowingContract::class);
    $hook->shouldReceive('narrow')->twice()->andReturnUsing(
        static function (Connection $connection, ?string $organisationId, array $before, array $after) use ($agent, $inactive, $reason, $cutoff, $lockVersion, &$shouldFail): void {
            expect($connection)->toBe(DB::connection())
                ->and($connection->transactionLevel())->toBe(2)
                ->and($organisationId)->toBe(PERIMETER_ORGANISATION)
                ->and(array_keys($before))->toEqualCanonicalizing([PERIMETER_PERSON, PERIMETER_CEILING, $agent->id, $inactive->id])
                ->and($before[PERIMETER_CEILING])->toBe([
                    'type' => 'ceiling', 'owner_principal_id' => PERIMETER_PERSON, 'deactivated_at' => null, 'deactivation_reason' => null,
                ])
                ->and($after[PERIMETER_CEILING])->toBe([
                    'type' => 'ceiling', 'owner_principal_id' => PERIMETER_PERSON, 'deactivated_at' => $cutoff,
                    'deactivation_reason' => DeactivationReasonEnum::OwnerDeactivated,
                ])
                ->and($after[PERIMETER_PERSON]['deactivation_reason'])->toBe($reason)
                ->and($after[$agent->id]['deactivation_reason'])->toBe(DeactivationReasonEnum::OwnerDeactivated)
                ->and($after[$inactive->id])->toBe($before[$inactive->id])
                ->and((int) $connection->table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($lockVersion + 1);

            foreach ([PERIMETER_PERSON, PERIMETER_CEILING, $agent->id] as $principalId) {
                expect(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', $principalId))->toBe(1)
                    ->and($connection->table('principals')->where('id', $principalId)->value('deactivated_at'))->not->toBeNull();
            }

            expect(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', $inactive->id))->toBe(0);
            $connection->table('perimeter_audit_fixtures')->insert(['operation' => 'principal-narrowing']);

            if ($shouldFail) {
                throw new RuntimeException('Mirror write failed.');
            }
        },
    );
    app()->instance(PrincipalNarrowingContract::class, $hook);
    $events = [];
    Event::listen(PrincipalDeactivatedEvent::class, static function (PrincipalDeactivatedEvent $event) use (&$events): void {
        $events[] = $event;
    });
    $deactivate = $reason === DeactivationReasonEnum::Erased
        ? fn () => $directory->markErased($principal)
        : fn () => $directory->deactivate($principal, $reason);

    $principal->organisation_id = PERIMETER_SIBLING;
    DB::transaction(function () use ($deactivate, $principal, $agent, $lockVersion): void {
        expect($deactivate)->toThrow(RuntimeException::class, 'Mirror write failed.')
            ->and($principal->deactivated_at)->toBeNull()
            ->and(DB::table('principals')->whereIn('id', [PERIMETER_PERSON, PERIMETER_CEILING, $agent->id])->whereNotNull('deactivated_at')->count())->toBe(0)
            ->and(DB::table('resource_grant_epochs')->count())->toBe(0)
            ->and(DB::table('perimeter_audit_fixtures')->count())->toBe(0)
            ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($lockVersion);
    });
    expect($events)->toBe([]);

    $shouldFail = false;
    DB::transaction(function () use ($deactivate, &$events): void {
        $deactivate();
        expect($events)->toBe([]);
    });

    expect($events)->toHaveCount(1)
        ->and($events[0]->reason)->toBe($reason)
        ->and($events[0]->ownedIds)->toEqualCanonicalizing([PERIMETER_CEILING, $agent->id, $inactive->id])
        ->and(DB::table('perimeter_audit_fixtures')->where('operation', 'principal-narrowing')->count())->toBe(1);
})->with([
    'deactivation' => DeactivationReasonEnum::Offboarded,
    'erasure tombstone' => DeactivationReasonEnum::Erased,
]);

it('proves delegation before creating or reactivating a member principal and audits only successful activation', function (): void {
    config()->set('access.resource_grants.enabled', true);
    $instant = now('UTC')->toImmutable()->startOfSecond();
    $this->travelTo($instant);
    $member = SpatieUser::query()->findOrFail(1);
    $principal = Principal::query()->findOrFail(PERIMETER_PERSON);
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertPrincipalActivation')->once()->with($member, PERIMETER_SIBLING, null);
    $delegation->shouldReceive('assertPrincipalActivation')->twice()
        ->with($member, PERIMETER_ORGANISATION, PERIMETER_PERSON)
        ->andReturnUsing(static fn () => throw new LogicException('Delegation was revoked.'), static fn () => null);
    $this->app->instance(ResourceRoleDelegationContract::class, $delegation);
    $directory = app(PrincipalDirectoryContract::class);
    expect($directory->forMember($member, PERIMETER_ORGANISATION, isProvisioning: true)->id)->toBe(PERIMETER_PERSON);
    $lockVersion = (int) DB::table('access_locks')->where('name', 'super_admin')->value('version');
    $new = $directory->forMember($member, PERIMETER_SIBLING, isProvisioning: true);
    expect($new->id)->not->toBe(PERIMETER_PERSON)->and($new->organisation_id)->toBe(PERIMETER_SIBLING)
        ->and(perimeterEpoch(PERIMETER_SIBLING, 'principal', $new->id))->toBe(1)
        ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($lockVersion + 1);
    $versionBeforeDeactivation = $lockVersion + 1;
    $directory->deactivate($principal, DeactivationReasonEnum::Offboarded);
    expect(fn () => $directory->forMember($member, PERIMETER_ORGANISATION, isProvisioning: true))->toThrow(LogicException::class, 'Delegation was revoked.')
        ->and($principal->fresh()->deactivation_reason)->toBe(DeactivationReasonEnum::Offboarded)
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe(1)
        ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($versionBeforeDeactivation + 1);
    expect($directory->forMember($member, PERIMETER_ORGANISATION, isProvisioning: true)->deactivated_at)->toBeNull()
        ->and(perimeterEpoch(PERIMETER_ORGANISATION, 'principal', PERIMETER_PERSON))->toBe(2)
        ->and(DB::table('perimeter_audit_fixtures')->where('operation', 'principal-activation')->count())->toBe(2);
    $audit = app(ResourceGrantGovernanceContract::class)->snapshots;
    expect($audit[0]['before'])->toBeNull()
        ->and($audit[0]['after'])->toBe([
            'public_id' => $new->id, 'organisation_id' => PERIMETER_SIBLING, 'deactivated_at' => null, 'is_provisioning' => true,
        ])
        ->and($audit[1]['before'])->toBe([
            'public_id' => PERIMETER_PERSON, 'organisation_id' => PERIMETER_ORGANISATION, 'deactivated_at' => $instant->toIso8601ZuluString(),
        ])
        ->and($audit[1]['after'])->toBe([
            'public_id' => PERIMETER_PERSON, 'organisation_id' => PERIMETER_ORGANISATION, 'deactivated_at' => null, 'is_provisioning' => true,
        ]);
    $directory->deactivate($new, DeactivationReasonEnum::Offboarded);
    $directory->deactivate($new, DeactivationReasonEnum::Offboarded);
    expect(perimeterEpoch(PERIMETER_SIBLING, 'principal', $new->id))->toBe(2);
});

it('does not activate or deactivate a resource principal from an uncommitted view', function (): void {
    config()->set('access.resource_grants.enabled', true);
    $directory = app(PrincipalDirectoryContract::class);
    $member = SpatieUser::query()->findOrFail(1);
    $principal = Principal::query()->findOrFail(PERIMETER_PERSON);
    DB::statement('PRAGMA read_uncommitted = 1');

    try {
        expect(fn () => $directory->forMember($member, PERIMETER_SIBLING, isProvisioning: true))
            ->toThrow(LogicException::class, 'could read uncommitted changes')
            ->and(fn () => $directory->deactivate($principal, DeactivationReasonEnum::Offboarded))
            ->toThrow(LogicException::class, 'could read uncommitted changes');
    } finally {
        DB::statement('PRAGMA read_uncommitted = 0');
    }

    expect($principal->fresh()->deactivated_at)->toBeNull();
})->skip(fn () => DB::connection()->getDriverName() !== 'sqlite', 'SQLite isolation flag only');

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

it('keeps a role-heavy perimeter within the SQLite 3.45 parser stack under six host subqueries', function (): void {
    // SQLite before 3.46 fails with "parser stack overflow" about 100 parser
    // entries deep. Before the flat role witnesses this nesting overflowed.
    $hostLevels = 6;
    $member = SpatieUser::query()->findOrFail(1);
    configurePerimeterRoleContext(PERIMETER_ORGANISATION, $member);
    $writer = app(WriteResourceGrantAction::class);
    $group = perimeterUserGroup();
    $group->members()->attach(1);

    foreach (range(1, 24) as $position) {
        $role = perimeterFixtureRole("role-{$position}");
        $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Role, 'subject' => perimeterRolePublicId($role),
            'resourceType' => 'fixture.added']), isProvisioning: true);

        if ($position % 2 === 1) {
            DB::table('model_has_roles')->insert(['role_id' => $role, 'model_id' => 1, 'model_type' => $member->getMorphClass(),
                'organisation_id' => PERIMETER_ORGANISATION]);
        } else {
            $group->roles()->attach($role);
        }
    }

    $nested = app(PerimeterEvaluatorService::class)->constraintFor(perimeterRequest('fixture.added'))->query()
        ->select('access_authorized.record_key');

    for ($level = 0; $level < $hostLevels; $level++) {
        $nested = DB::table("perimeter_fixtures as host_{$level}")->select("host_{$level}.id")->whereIn("host_{$level}.id", $nested);
    }

    expect($nested->orderBy('id')->pluck('id')->map(static fn (mixed $id): int => (int) $id)->all())->toBe([1, 2, 3]);
});

/** Nests a perimeter constraint in host whereIn subqueries, as products do. */
function perimeterInHostSubqueries(PerimeterRequestData $request, int $hostLevels): SqlBuilder
{
    $nested = app(PerimeterEvaluatorService::class)->constraintFor($request)->query()->select('access_authorized.record_key');

    for ($level = 0; $level < $hostLevels; $level++) {
        $nested = DB::table("perimeter_fixtures as host_{$level}")->select("host_{$level}.id")->whereIn("host_{$level}.id", $nested);
    }

    return $nested;
}

it('keeps a role-bound credential child with its nested parent perimeter within the SQLite 3.45 parser stack under two host subqueries', function (): void {
    // The parent perimeter stays nested in the child (exact comparison and
    // semijoin), so this shape supports two host levels on SQLite 3.40.
    $member = SpatieUser::query()->findOrFail(1);
    configurePerimeterRoleContext(PERIMETER_ORGANISATION, $member);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([
        ...app(ResourceRegistryService::class)->types(),
        new ResourceTypeData('fixture.child', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], parentType: 'fixture.item'),
    ], sources: ['fixture.import' => new ResourceSourceData]));
    $writer = app(WriteResourceGrantAction::class);
    $role = perimeterFixtureRole('bound');
    DB::table('model_has_roles')->insert(['role_id' => $role, 'model_id' => 1, 'model_type' => $member->getMorphClass(),
        'organisation_id' => PERIMETER_ORGANISATION]);
    $parentGrants = [];

    foreach (['fixture.item', 'fixture.child'] as $type) {
        $parentGrants[$type] = $writer->create(proposedPerimeterGrant(['subjectKind' => GrantSubjectEnum::Role,
            'subject' => perimeterRolePublicId($role), 'resourceType' => $type]), isProvisioning: true);
        $writer->create(proposedPerimeterGrant(['subject' => PERIMETER_CEILING, 'resourceType' => $type,
            'constraints' => ['access.role-binding' => ['version' => 1, 'mode' => 'allowlist', 'values' => [perimeterRolePublicId($role)]]]]), isProvisioning: true);
    }

    app(PerimeterActorResolverContract::class)->actor = new PerimeterActorData(PERIMETER_PERSON, PERIMETER_ORGANISATION, 'web', PERIMETER_CEILING, true, true);
    $ids = static fn (SqlBuilder $query): array => $query->pluck('id')->map(static fn (mixed $id): int => (int) $id)->sort()->values()->all();
    $evaluator = app(PerimeterEvaluatorService::class);
    expect($ids(perimeterInHostSubqueries(perimeterRequest('fixture.child'), 2)))->toBe([1, 2, 3])
        ->and($evaluator->orderedKeys(perimeterRequest('fixture.child'), null, 10))->toBe([1, 2, 3]);

    // The parent stays mandatory: without it a caller's OR filter reveals nothing.
    $writer->revoke((string) $parentGrants['fixture.item'], PERIMETER_ORGANISATION, 'parent-removed');
    $widened = app(PerimeterEvaluatorService::class)->constraintFor(perimeterRequest('fixture.child'))->query()
        ->orWhere('access_authorized.record_key', '>', 0);
    expect($ids(perimeterInHostSubqueries(perimeterRequest('fixture.child'), 2)))->toBe([])
        ->and($widened->pluck('access_authorized.record_key')->all())->toBe([])
        ->and($evaluator->orderedKeys(perimeterRequest('fixture.child'), null, 10))->toBe([]);
});

it('keeps an attribute-bearing perimeter within the SQLite 3.45 parser stack under five host subqueries', function (): void {
    createPerimeterGrant(['fixture.area' => ['version' => 1, 'operator' => 'equals', 'value' => 'support']]);
    createPerimeterGrant(['fixture.path' => ['version' => 1, 'operator' => 'prefix', 'value' => 'docs/handbook']]);

    expect(perimeterInHostSubqueries(perimeterRequest(), 5)->pluck('id')->map(static fn (mixed $id): int => (int) $id)->sort()->values()->all())
        ->toBe([1, 2]);

    // A single-operator attribute still checks the stored operand type.
    DB::table('resource_grant_terms')->where('constraint_name', 'fixture.area')->update(['operand_type' => 'uuid']);
    expect(app(PerimeterEvaluatorService::class)->allowsMany(perimeterRequest(), [1, 2, 3]))->toBe([2]);
});

it('keeps a relation-attribute perimeter within the SQLite 3.45 parser stack under four host subqueries', function (): void {
    Schema::create('perimeter_relations', static function (Blueprint $table): void {
        $table->integer('record_id');
        $table->uuid('organisation_id');
        $table->string('visibility');
    });
    DB::table('perimeter_relations')->insert(['record_id' => 1, 'organisation_id' => PERIMETER_ORGANISATION, 'visibility' => 'standard']);
    $relation = new ResourceRelationData('perimeter_relations', 'record_id', 'visibility', 'organisation_id');
    $resource = new ResourceTypeData('fixture.related-visibility', 'perimeter_fixtures', 'id', 'organisation_id', ['read'], attributes: [
        'visibility' => new ResourceAttributeData('visibility', 'text', ['at_most'], order: ['basic', 'standard'], relation: $relation),
    ]);
    $this->app->instance(ResourceRegistryService::class, new ResourceRegistryService([$resource]));
    createPerimeterGrant(['visibility' => ['version' => 1, 'operator' => 'at_most', 'level' => 'standard']], type: 'fixture.related-visibility');

    expect(perimeterInHostSubqueries(perimeterRequest('fixture.related-visibility'), 4)->pluck('id')->map(static fn (mixed $id): int => (int) $id)->all())
        ->toBe([1]);
});

it('adds one member without rechecking every existing member of a large group', function (): void {
    configurePerimeterRoleContext(PERIMETER_ORGANISATION);
    $group = perimeterUserGroup();
    $delegation = Mockery::mock(ResourceRoleDelegationContract::class);
    $delegation->shouldReceive('assertGroupChange');
    app()->instance(ResourceRoleDelegationContract::class, $delegation);
    $action = app(WriteResourceGroupAction::class);
    $countQueries = static function (Closure $work): int {
        DB::flushQueryLog();
        DB::enableQueryLog();
        $work();
        DB::disableQueryLog();

        return count(DB::getQueryLog());
    };
    $newUser = static fn (int $number): SpatieUser => SpatieUser::query()->forceCreate(['id' => 1000 + $number, 'name' => "member{$number}"]);

    $first = $countQueries(fn () => $action->addMember($group, $newUser(0), isProvisioning: true));
    $now = now('UTC')->format('Y-m-d H:i:s');

    for ($number = 1; $number <= 200; $number++) {
        DB::table('user_group_user')->insert(['user_group_id' => $group->getKey(), 'user_id' => $newUser($number)->getKey(), 'created_at' => $now, 'updated_at' => $now]);
    }

    $later = $countQueries(fn () => $action->addMember($group, $newUser(201), isProvisioning: true));

    $removal = $countQueries(fn () => $action->removeMember($group, $newUser(202), isProvisioning: true));
    // A role sync still covers every member, in set queries.
    $sync = $countQueries(fn () => $action->syncRoles($group, [], isProvisioning: true));

    expect($later)->toBe($first)
        ->and($removal)->toBeLessThanOrEqual($first)
        ->and($sync)->toBeLessThan($first * 2);
});
