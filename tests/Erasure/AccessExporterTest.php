<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\PrincipalDirectoryContract;
use Qiick\Access\Erasure\AccessEraser;
use Qiick\Access\Export\AccessExporter;
use Qiick\Access\Tests\Support\SpatieUser;
use Spatie\Permission\PermissionRegistrar;

/**
 * A person with every kind of access data: an organisation principal that
 * owns an agent, a service principal they only created, a membership in an
 * organisation group and an instance group, a grant they made to someone
 * else, and direct roles and permissions in the organisation and globally.
 *
 * @return array{user: SpatieUser, other: SpatieUser, organisationId: string, principalIds: array{member: string, owned: string, created: string}}
 */
function seedExportSubject(): array
{
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $other = SpatieUser::query()->create(['email' => 'other@example.test']);
    $organisationId = (string) Str::uuid();
    $directory = app(PrincipalDirectoryContract::class);
    $member = $directory->forMember($user, $organisationId);
    $owned = $directory->createService('agent', $organisationId, 'Subject agent', $member, metadata: ['purpose' => 'reports']);
    DB::table('principals')->where('id', $owned->id)->update([
        'source' => 'scim', 'source_connection_public_id' => '01000000-0000-7000-8000-000000000003', 'external_id' => 'provider-agent',
    ]);
    // Owned and created by the person: reported once, as owned.
    $directory->createService('agent', $organisationId, 'Owned and created', $member, createdBy: $user);
    $created = $directory->createService('service', $organisationId, 'Created service', createdBy: $user);
    // A creation date the database lost: exported as null, not as an error.
    DB::table('principals')->where('id', $created->id)->update(['created_at' => null]);

    $organisationGroupId = DB::table('user_groups')->insertGetId(['public_id' => '01000000-0000-7000-8000-000000000001', 'name' => 'Editors', 'organisation_id' => $organisationId, 'is_instance' => false]);
    $instanceGroupId = DB::table('user_groups')->insertGetId(['public_id' => '01000000-0000-7000-8000-000000000002', 'name' => 'Instance admins', 'is_instance' => true]);
    DB::table('user_group_user')->insert([
        ['user_group_id' => $organisationGroupId, 'user_id' => $user->getKey(), 'granted_by' => null, 'source' => 'scim', 'expires_at' => '2030-01-02 03:04:05'],
        ['user_group_id' => $instanceGroupId, 'user_id' => $user->getKey(), 'granted_by' => null, 'source' => null, 'expires_at' => null],
        ['user_group_id' => $organisationGroupId, 'user_id' => $other->getKey(), 'granted_by' => $user->getKey(), 'source' => null, 'expires_at' => null],
    ]);

    $superAdminRoleId = DB::table('roles')->insertGetId(['name' => 'super-admin', 'guard_name' => 'web']);
    $editorRoleId = DB::table('roles')->insertGetId(['name' => 'editor', 'guard_name' => 'web', 'organisation_id' => $organisationId]);
    $permissionId = DB::table('permissions')->insertGetId(['name' => 'can-show-reports', 'guard_name' => 'web']);
    $assignment = ['model_type' => $user->getMorphClass(), 'model_id' => $user->getKey()];
    DB::table('model_has_roles')->insert([
        [...$assignment, 'role_id' => $superAdminRoleId, 'organisation_id' => $organisationId],
        [...$assignment, 'role_id' => $editorRoleId, 'organisation_id' => $organisationId],
    ]);
    DB::table('model_has_permissions')->insert([
        [...$assignment, 'permission_id' => $permissionId, 'organisation_id' => $organisationId],
        [...$assignment, 'permission_id' => $permissionId, 'organisation_id' => '02000000-0000-7000-8000-000000000009'],
    ]);

    return [
        'user' => $user,
        'other' => $other,
        'organisationId' => $organisationId,
        'principalIds' => ['member' => $member->id, 'owned' => $owned->id, 'created' => $created->id],
    ];
}

it('exports every store the eraser writes, as observed JSON rows keyed by public ids', function (): void {
    $this->travelTo(new DateTimeImmutable('2026-11-30T10:00:00Z'));
    ['user' => $user, 'other' => $other, 'organisationId' => $organisationId, 'principalIds' => $principalIds] = seedExportSubject();

    $export = app(AccessExporter::class)->export((string) $user->getKey(), (string) Str::uuid());

    $eraserStores = array_keys(app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::DELETE, dryRun: true)->stores);
    $principalRows = collect($export['principals']['rows'])->keyBy('id');
    $membershipRows = collect($export['user_group_user']['rows']);

    expect(array_keys($export))->toBe(array_values(array_filter($eraserStores, static fn (string $store): bool => ! str_contains($store, ':'))))
        ->and(array_unique(array_column($export, 'basis')))->toBe(['observed'])
        ->and(json_encode($export, JSON_THROW_ON_ERROR))->toBeString()
        // The frozen row shape: every cell is a JSON scalar or null, never a nested value.
        ->and(collect($export)->pluck('rows')->flatten(2)->reject(static fn (mixed $cell): bool => $cell === null || is_scalar($cell))->all())->toBe([])
        ->and($principalRows->map(fn (array $row): string => $row['relation'])->only(array_values($principalIds))->all())->toEqual([
            $principalIds['member'] => 'subject',
            $principalIds['owned'] => 'owned',
            $principalIds['created'] => 'created',
        ])
        ->and($principalRows->where('name', 'Owned and created')->pluck('relation')->all())->toBe(['owned'])
        ->and($principalRows[$principalIds['owned']])->toBe([
            'id' => $principalIds['owned'],
            'relation' => 'owned',
            'type' => 'agent',
            'name' => 'Subject agent',
            'organisation_id' => $organisationId,
            'owner_principal_id' => $principalIds['member'],
            'expires_at' => null,
            'deactivated_at' => null,
            'deactivation_reason' => null,
            'source' => 'scim',
            'source_connection_public_id' => '01000000-0000-7000-8000-000000000003',
            'external_id' => 'provider-agent',
            'metadata' => '{"purpose":"reports"}',
            'created_at' => '2026-11-30T10:00:00Z',
        ])
        ->and($principalRows[$principalIds['created']])->toBe(['id' => $principalIds['created'], 'relation' => 'created', 'type' => 'service', 'created_at' => null])
        ->and($principalRows[$principalIds['owned']]['metadata'])->toBe('{"purpose":"reports"}')
        ->and($principalRows[$principalIds['owned']]['owner_principal_id'])->toBe($principalIds['member'])
        ->and($principalRows[$principalIds['member']]['organisation_id'])->toBe($organisationId)
        ->and($principalRows[$principalIds['member']]['created_at'])->toEndWith('Z')
        ->and($principalRows->first())->not->toHaveKeys(['user_id', 'created_by'])
        ->and($membershipRows->where('relation', 'member')->pluck('group_name')->all())->toBe(['Editors', 'Instance admins'])
        ->and($membershipRows->first())->toBe([
            'relation' => 'member',
            'group_public_id' => '01000000-0000-7000-8000-000000000001',
            'group_name' => 'Editors',
            'organisation_id' => $organisationId,
            'source' => 'scim',
            'starts_at' => null,
            'expires_at' => '2030-01-02T03:04:05Z',
            'created_at' => null,
        ])
        ->and($membershipRows->where('relation', 'granted_by')->values()->all())->toBe([[
            'relation' => 'granted_by',
            'group_public_id' => '01000000-0000-7000-8000-000000000001',
            'created_at' => null,
        ]])
        ->and(json_encode($export, JSON_THROW_ON_ERROR))->not->toContain('"user_id"')
        ->and(array_column($export['model_has_roles']['rows'], 'name'))->toBe(['editor', 'super-admin'])
        ->and($export['model_has_roles']['rows'][0])->toBe(['name' => 'editor', 'guard_name' => 'web', 'organisation_id' => $organisationId])
        ->and($export['model_has_permissions']['rows'])->toHaveCount(2)
        ->and(DB::table('user_group_user')->where('granted_by', $user->getKey())->where('user_id', $other->getKey())->exists())->toBeTrue();
});

it('writes nothing while it exports', function (): void {
    ['user' => $user] = seedExportSubject();
    $writes = [];
    DB::listen(static function ($query) use (&$writes): void {
        if (! str_starts_with(strtolower(ltrim($query->sql)), 'select')) {
            $writes[] = $query->sql;
        }
    });

    app(AccessExporter::class)->export((string) $user->getKey(), (string) Str::uuid());

    expect($writes)->toBe([]);
});

it('keeps to the organisation scope the eraser honours', function (): void {
    ['user' => $user, 'organisationId' => $organisationId, 'principalIds' => $principalIds] = seedExportSubject();
    $otherOrganisationPrincipal = app(PrincipalDirectoryContract::class)->forMember($user, (string) Str::uuid());

    $export = app(AccessExporter::class)->export((string) $user->getKey(), (string) Str::uuid(), organisationId: strtoupper($organisationId));
    $exportedPrincipalIds = array_column($export['principals']['rows'], 'id');

    expect($exportedPrincipalIds)->toHaveCount(4)
        ->and($exportedPrincipalIds)->toContain(...array_values($principalIds))
        ->and($exportedPrincipalIds)->not->toContain($otherOrganisationPrincipal->id)
        // The person's own organisation membership and the grant they made there.
        ->and(array_column($export['user_group_user']['rows'], 'group_public_id'))->toBe(['01000000-0000-7000-8000-000000000001', '01000000-0000-7000-8000-000000000001'])
        // The instance super-admin grant stays out of an organisation's export, as it stays out of its erasure.
        ->and(array_column($export['model_has_roles']['rows'], 'name'))->toBe(['editor'])
        ->and($export['model_has_permissions']['rows'])->toBe([['name' => 'can-show-reports', 'guard_name' => 'web', 'organisation_id' => $organisationId]]);
});

it('exports no direct grant for an organisation when grants carry no team', function (): void {
    ['user' => $user, 'organisationId' => $organisationId] = seedExportSubject();
    config()->set('permission.teams', false);
    app(PermissionRegistrar::class)->teams = false;

    $scoped = app(AccessExporter::class)->export((string) $user->getKey(), (string) Str::uuid(), organisationId: $organisationId);
    $unscoped = app(AccessExporter::class)->export((string) $user->getKey(), (string) Str::uuid());

    expect($scoped['model_has_roles']['rows'])->toBe([])
        ->and($scoped['model_has_permissions']['rows'])->toBe([])
        ->and($unscoped['model_has_roles']['rows'][0])->toBe(['name' => 'editor', 'guard_name' => 'web']);
});

it('exports empty stores for tables the product does not have', function (): void {
    ['user' => $user] = seedExportSubject();
    Schema::withoutForeignKeyConstraints(static fn () => Schema::drop('principals'));
    Schema::drop('user_group_user');
    Schema::drop('model_has_permissions');

    $export = app(AccessExporter::class)->export((string) $user->getKey(), (string) Str::uuid());

    expect($export['principals']['rows'])->toBe([])
        ->and($export['user_group_user']['rows'])->toBe([])
        ->and($export['model_has_permissions']['rows'])->toBe([])
        ->and($export['model_has_roles']['rows'])->not->toBe([]);
});

it('refuses the inputs the eraser refuses, naming the export', function (array $arguments, string $message): void {
    expect(fn () => app(AccessExporter::class)->export(...$arguments))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'a user key that is no id' => [['not-an-id', '01000000-0000-7000-8000-000000000001'], 'Invalid access export user key.'],
    'a user public id that is no UUID' => [['1', 'not-a-uuid'], 'Invalid access export arguments.'],
    'a public id that is no UUID' => [['1', '01000000-0000-7000-8000-000000000001', ['not-a-uuid']], 'Invalid access export public identifier.'],
    'an organisation that is no UUID' => [['1', '01000000-0000-7000-8000-000000000001', [], 'not-a-uuid'], 'Invalid access export arguments.'],
]);

it('never treats a supplied public id as the person\'s principal', function (): void {
    ['user' => $user, 'other' => $other, 'organisationId' => $organisationId, 'principalIds' => $principalIds] = seedExportSubject();
    $directory = app(PrincipalDirectoryContract::class);
    $othersMember = $directory->forMember($other, $organisationId);
    $othersAgent = $directory->createService('agent', $organisationId, 'Other person\'s agent', $othersMember, metadata: ['note' => 'private to the other person']);

    $export = app(AccessExporter::class)->export((string) $user->getKey(), (string) Str::uuid(), [strtoupper($othersMember->id), $othersAgent->id, $principalIds['created']]);
    $rows = collect($export['principals']['rows']);
    $json = json_encode($export, JSON_THROW_ON_ERROR);

    expect($rows->pluck('id')->all())->not->toContain($othersMember->id, $othersAgent->id)
        ->and($rows->where('id', $principalIds['created'])->values()->all())->toBe([['id' => $principalIds['created'], 'relation' => 'created', 'type' => 'service', 'created_at' => null]])
        ->and($json)->not->toContain('private to the other person')
        ->and($json)->not->toContain('Other person');
});

it('exports a record the person authored about another user as a reference only', function (): void {
    $this->travelTo(new DateTimeImmutable('2026-11-30T10:00:00Z'));
    ['user' => $user, 'other' => $other, 'organisationId' => $organisationId] = seedExportSubject();
    $directory = app(PrincipalDirectoryContract::class);
    // The person creates an agent that belongs to another user.
    $othersAgent = $directory->createService('agent', $organisationId, 'Other person\'s agent', $directory->forMember($other, $organisationId), $user, ['owner_note' => 'private to the other person']);

    $export = app(AccessExporter::class)->export((string) $user->getKey(), (string) Str::uuid());
    $json = json_encode($export, JSON_THROW_ON_ERROR);

    expect(collect($export['principals']['rows'])->firstWhere('id', $othersAgent->id))->toBe([
        'id' => $othersAgent->id,
        'relation' => 'created',
        'type' => 'agent',
        'created_at' => '2026-11-30T10:00:00Z',
    ])
        ->and($json)->not->toContain('Other person')
        ->and($json)->not->toContain('private to the other person')
        ->and($json)->not->toContain($directory->forMember($other, $organisationId)->id)
        ->and($json)->not->toContain((string) $other->getKey().',');
});

it('exports and erases each of the person\'s principals once across overlapping links', function (): void {
    ['user' => $user, 'principalIds' => $principalIds] = seedExportSubject();
    // A second membership the person's first principal also owns and created.
    $second = app(PrincipalDirectoryContract::class)->forMember($user, (string) Str::uuid());
    DB::table('principals')->whereIn('id', [$principalIds['member'], $second->id])->update(['created_by' => $user->getKey()]);
    DB::table('principals')->where('id', $second->id)->update(['owner_principal_id' => $principalIds['member'], 'created_at' => null]);

    $userPublicId = (string) Str::uuid();
    $rows = collect(app(AccessExporter::class)->export((string) $user->getKey(), $userPublicId)['principals']['rows']);

    expect($rows->where('id', $principalIds['member'])->pluck('relation')->all())->toBe(['subject'])
        ->and($rows->where('id', $second->id)->values()->all())->toHaveCount(1)
        ->and($rows->firstWhere('id', $second->id))->toMatchArray(['relation' => 'subject', 'created_at' => null, 'owner_principal_id' => $principalIds['member']]);

    $report = app(AccessEraser::class)->erase((string) $user->getKey(), $userPublicId, AccessEraser::ANONYMISE);

    expect($report->stores['principals']['kept'])->toBe(2)
        ->and($second->refresh()->deactivation_reason?->value)->toBe('erased');
});

it('anonymises the person\'s principals as erased users and the ones they own as erased owners', function (): void {
    ['user' => $user, 'principalIds' => $principalIds] = seedExportSubject();

    app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::ANONYMISE);

    expect(DB::table('principals')->where('id', $principalIds['member'])->value('name'))->toBe('Erased user')
        ->and(DB::table('principals')->where('id', $principalIds['owned'])->value('name'))->toBe('Erased owner');
});
