<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Encryption\Encrypter;
use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Access\Contracts\ActiveUsersContract;
use Qiick\Access\Contracts\PrincipalDirectoryContract;
use Qiick\Access\Contracts\PrincipalNarrowingContract;
use Qiick\Access\EffectivePermissionResolver;
use Qiick\Access\Enums\DeactivationReasonEnum;
use Qiick\Access\Erasure\AccessEraser;
use Qiick\Access\Events\SubjectErasedEvent;
use Qiick\Access\Principals\Principal;
use Qiick\Access\StepUp\StepUpStateService;
use Qiick\Access\StepUp\StepUpStoreService;
use Qiick\Access\SuperAdminGuard;
use Qiick\Access\Tests\Support\SpatieUser;
use Spatie\Permission\PermissionRegistrar;

it('erases only the selected account step-up state and honours dry runs and organisation scope', function (): void {
    (require dirname(__DIR__, 2).'/database/migrations/step-up/2026_12_13_000000_create_access_step_up_states_table.php')->up();
    $encrypter = Crypt::getFacadeRoot();

    try {
        $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
        $other = SpatieUser::query()->create(['email' => 'other@example.test']);
        $store = app(StepUpStoreService::class);

        foreach ([$user, $other] as $account) {
            $store->write((string) $account->getKey(), static fn (StepUpStateService $state) => $state->put('factor:password', 100));
        }

        Crypt::swap((new Encrypter(random_bytes(32), 'aes-256-cbc'))->previousKeys([Crypt::getKey()]));
        expect($store->write((string) $other->getKey(), static fn (StepUpStateService $state) => $state->get('factor:password')))->toBe(100);

        $eraser = app(AccessEraser::class);
        $userId = (string) $user->getKey();
        $publicId = (string) Str::uuid();
        $organisation = (string) Str::uuid();
        expect($eraser->erase($userId, $publicId, AccessEraser::DELETE, organisationId: $organisation)->stores[StepUpStoreService::TABLE]['kept'])->toBe(1)
            ->and($eraser->erase($userId, $publicId, AccessEraser::DELETE, dryRun: true)->stores[StepUpStoreService::TABLE]['deleted'])->toBe(1)
            ->and(DB::table(StepUpStoreService::TABLE)->count())->toBe(2)
            ->and($eraser->erase($userId, $publicId, AccessEraser::ANONYMISE)->stores[StepUpStoreService::TABLE]['deleted'])->toBe(1)
            ->and(DB::table(StepUpStoreService::TABLE)->value('account_key'))->toBe(StepUpStoreService::accountKey((string) $other->getKey()));
    } finally {
        Crypt::swap($encrypter);
        Schema::dropIfExists(StepUpStoreService::TABLE);
    }
});

it('erases only the selected organisation and keeps the product user row', function (): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $organisationId = (string) Str::uuid();
    $directory = app(PrincipalDirectoryContract::class);
    $member = $directory->forMember($user, $organisationId);
    $otherMember = $directory->forMember($user, (string) Str::uuid());
    $directory->deactivate($member, DeactivationReasonEnum::Offboarded);
    $offboardedAt = $member->refresh()->deactivated_at;
    $this->travel(30)->days();

    app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), 'anonymise', [$member->id], organisationId: $organisationId);

    expect(Principal::query()->findOrFail($member->id)->user_id)->toBeNull()
        ->and($member->refresh()->deactivated_at->equalTo($offboardedAt))->toBeTrue()
        ->and(Principal::query()->findOrFail($otherMember->id)->user_id)->toBe($user->getKey())
        ->and(DB::table('users')->where('id', $user->getKey())->exists())->toBeTrue();
});

it('derives the principal erasure plan and writes from the stored account and organisation', function (bool $isOrganisationScoped): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $other = SpatieUser::query()->create(['email' => 'other@example.test']);
    $organisationId = (string) Str::uuid();
    $siblingId = (string) Str::uuid();
    $directory = app(PrincipalDirectoryContract::class);
    $member = $directory->forMember($user, $organisationId);
    $directory->forMember($user, $siblingId);
    $directory->createService('agent', $organisationId, 'Subject agent', $member);
    $otherMembership = $directory->forMember($other, $organisationId);
    $otherSiblingMembership = $directory->forMember($other, $siblingId);
    $otherAttributes = $otherMembership->refresh()->getAttributes();
    $otherSiblingAttributes = $otherSiblingMembership->refresh()->getAttributes();
    $publicId = (string) Str::uuid();

    $erase = fn (bool $isDryRun) => app(AccessEraser::class)->erase(
        (string) $user->getKey(),
        $publicId,
        AccessEraser::DELETE,
        [$member->id, $otherMembership->id, $otherSiblingMembership->id],
        organisationId: $isOrganisationScoped ? $organisationId : null,
        dryRun: $isDryRun,
    );

    $report = $erase(true);
    expect($report->stores['principals']['anonymised'])->toBe($isOrganisationScoped ? 2 : 3)
        ->and($report->stores['cleartext:principals.id']['kept'])->toBe($isOrganisationScoped ? 1 : 2);

    expect($erase(false)->stores['principals'])->toBe($report->stores['principals'])
        ->and($member->refresh()->user_id)->toBeNull()
        ->and($otherMembership->refresh()->getAttributes())->toBe($otherAttributes)
        ->and($otherSiblingMembership->refresh()->getAttributes())->toBe($otherSiblingAttributes);
})->with([true, false]);

it('narrows an erased principal and its detached ceilings inside the fleet erasure transaction', function (): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $organisationId = (string) Str::uuid();
    $directory = app(PrincipalDirectoryContract::class);
    $member = $directory->forMember($user, $organisationId);
    $ceiling = $directory->createService('ceiling', $organisationId, 'Ceiling', $member);
    $unaffected = $directory->forMember($user, (string) Str::uuid());
    $lockVersion = (int) DB::table('access_locks')->where('name', 'super_admin')->value('version');
    $shouldFail = true;
    $hook = Mockery::mock(PrincipalNarrowingContract::class);
    $hook->shouldReceive('narrow')->twice()->andReturnUsing(
        static function (Connection $connection, ?string $boundary, array $before, array $after) use ($organisationId, $member, $ceiling, $lockVersion, &$shouldFail): void {
            expect($connection)->toBe(DB::connection())
                ->and($connection->transactionLevel())->toBe(1)
                ->and($boundary)->toBe($organisationId)
                ->and(array_keys($before))->toEqualCanonicalizing([$member->id, $ceiling->id])
                ->and($before[$ceiling->id]['owner_principal_id'])->toBe($member->id)
                ->and($after[$ceiling->id]['owner_principal_id'])->toBeNull()
                ->and($after[$ceiling->id]['deactivation_reason'])->toBe(DeactivationReasonEnum::OwnerDeactivated)
                ->and($after[$member->id]['deactivation_reason'])->toBe(DeactivationReasonEnum::Erased)
                ->and($connection->table('principals')->where('id', $member->id)->value('user_id'))->toBeNull()
                ->and((int) $connection->table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($lockVersion + 1);

            if ($shouldFail) {
                throw new RuntimeException('Mirror erasure failed.');
            }
        },
    );
    app()->instance(PrincipalNarrowingContract::class, $hook);
    $userPublicId = (string) Str::uuid();
    $eraser = app(AccessEraser::class);
    $erase = fn (bool $isDryRun = false) => $eraser->erase((string) $user->getKey(), $userPublicId, AccessEraser::DELETE, organisationId: $organisationId, dryRun: $isDryRun);

    expect($erase(true)->stores['principals']['anonymised'])->toBe(2)
        ->and($erase)->toThrow(RuntimeException::class, 'Mirror erasure failed.')
        ->and($member->fresh()->user_id)->toBe($user->getKey())
        ->and($ceiling->fresh()->owner_principal_id)->toBe($member->id)
        ->and((int) DB::table('access_locks')->where('name', 'super_admin')->value('version'))->toBe($lockVersion);

    $shouldFail = false;
    expect($erase()->stores['principals']['anonymised'])->toBe(2)
        ->and($ceiling->fresh()->owner_principal_id)->toBeNull()
        ->and($unaffected->fresh()->user_id)->toBe($user->getKey());
});

it('preserves instance super-admin grants when erasing one organisation', function (): void {
    $organisationId = (string) Str::uuid();
    $directMember = SpatieUser::query()->create(['email' => 'direct@example.test']);
    $groupMember = SpatieUser::query()->create(['email' => 'group@example.test']);
    $superAdminRoleId = DB::table('roles')->insertGetId(['name' => 'super-admin', 'guard_name' => 'web']);
    $memberRoleId = DB::table('roles')->insertGetId(['name' => 'member', 'guard_name' => 'web']);
    $assignment = ['model_type' => $directMember->getMorphClass(), 'model_id' => $directMember->getKey(), 'organisation_id' => $organisationId];
    DB::table('model_has_roles')->insert([
        [...$assignment, 'role_id' => $superAdminRoleId],
        [...$assignment, 'role_id' => $memberRoleId],
    ]);

    $instanceGroupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'Instance admins', 'is_instance' => true]);
    $organisationGroupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'Members', 'organisation_id' => $organisationId, 'is_instance' => false]);
    DB::table('user_group_role')->insert(['user_group_id' => $instanceGroupId, 'role_id' => $superAdminRoleId]);
    DB::table('user_group_user')->insert([
        ['user_group_id' => $instanceGroupId, 'user_id' => $groupMember->getKey()],
        ['user_group_id' => $organisationGroupId, 'user_id' => $groupMember->getKey()],
    ]);

    $resolver = app(EffectivePermissionResolver::class);
    // The organisation role next to super-admin withholds the bypass until erased.
    expect($resolver->isSuperAdmin($directMember))->toBeFalse()
        ->and($resolver->isSuperAdmin($groupMember))->toBeTrue();

    $eraser = app(AccessEraser::class);
    $eraser->erase((string) $directMember->getKey(), (string) Str::uuid(), AccessEraser::DELETE, organisationId: $organisationId);
    $eraser->erase((string) $groupMember->getKey(), (string) Str::uuid(), AccessEraser::ANONYMISE, organisationId: $organisationId);

    expect(DB::table('model_has_roles')->pluck('role_id')->all())->toEqual([$superAdminRoleId])
        ->and(DB::table('user_group_user')->pluck('user_group_id')->all())->toEqual([$instanceGroupId])
        ->and($resolver->isSuperAdmin($directMember))->toBeTrue()
        ->and($resolver->isSuperAdmin($groupMember))->toBeTrue();

    $eraser->erase((string) $directMember->getKey(), (string) Str::uuid(), AccessEraser::DELETE);

    expect(fn () => $eraser->erase((string) $groupMember->getKey(), (string) Str::uuid(), AccessEraser::ANONYMISE))
        ->toThrow(LogicException::class, 'Access erasure would remove the last active super-admin.')
        ->and($resolver->isSuperAdmin($directMember))->toBeFalse()
        ->and($resolver->isSuperAdmin($groupMember))->toBeTrue();
});

it('rolls back erasure of the sole direct super-admin and keeps their principal and role', function (): void {
    Event::fake([SubjectErasedEvent::class]);
    $user = SpatieUser::query()->create(['email' => 'sole-admin@example.test']);
    $organisation = (string) Str::uuid();
    $principal = app(PrincipalDirectoryContract::class)->forMember($user, $organisation);
    $role = DB::table('roles')->insertGetId(['name' => 'super-admin', 'guard_name' => 'web']);
    DB::table('model_has_roles')->insert(['role_id' => $role, 'model_type' => $user->getMorphClass(),
        'model_id' => $user->getKey(), 'organisation_id' => $organisation]);

    $eraser = app(AccessEraser::class);
    $publicId = (string) Str::uuid();

    expect($eraser->erase((string) $user->getKey(), $publicId, AccessEraser::DELETE, dryRun: true)->stores['model_has_roles']['deleted'])->toBe(1)
        ->and(fn () => $eraser->erase((string) $user->getKey(), $publicId, AccessEraser::DELETE))
        ->toThrow(LogicException::class, 'Access erasure would remove the last active super-admin.')
        ->and($principal->fresh()->user_id)->toBe($user->getKey())
        ->and(DB::table('model_has_roles')->count())->toBe(1)
        ->and(app(EffectivePermissionResolver::class)->isSuperAdmin($user))->toBeTrue();
    Event::assertNotDispatched(SubjectErasedEvent::class);

    app()->offsetUnset(ActiveUsersContract::class);
    expect(fn () => $eraser->erase((string) $user->getKey(), $publicId, AccessEraser::DELETE))
        ->toThrow(LogicException::class, 'Super-admin erasure requires the active users query on the erasure connection.');
});

it('keeps the native super-admin recount bounded as accounts without roles are added', function (): void {
    DB::table('users')->insert(array_fill(0, 49, ['email' => null]));
    $user = SpatieUser::query()->create(['email' => 'admin@example.test']);
    $role = DB::table('roles')->insertGetId(['name' => 'super-admin', 'guard_name' => 'web']);
    DB::table('model_has_roles')->insert(['role_id' => $role, 'model_type' => $user->getMorphClass(),
        'model_id' => $user->getKey(), 'organisation_id' => (string) Str::uuid()]);
    $guard = app(SuperAdminGuard::class);
    $recountQueries = static function () use ($guard): int {
        DB::flushQueryLog();
        DB::enableQueryLog();

        try {
            expect($guard->wouldLeaveNoActiveSuperAdmin(static fn () => DB::table('model_has_roles')->delete()))->toBeTrue();

            return count(DB::getQueryLog());
        } finally {
            DB::disableQueryLog();
        }
    };

    $small = $recountQueries();
    DB::table('users')->insert(array_fill(0, 150, ['email' => null]));
    $organisation = (string) Str::uuid();
    $localRole = DB::table('roles')->insertGetId(['name' => 'super-admin', 'guard_name' => 'web', 'organisation_id' => $organisation]);
    DB::table('model_has_roles')->insert(['role_id' => $localRole, 'model_type' => $user->getMorphClass(),
        'model_id' => SpatieUser::query()->max('id'), 'organisation_id' => $organisation]);

    expect($recountQueries())->toBe($small)
        ->and($small)->toBeLessThan(30);

    DB::table('model_has_roles')->delete();
    DB::table('roles')->delete();
    DB::flushQueryLog();
    DB::enableQueryLog();

    try {
        expect($guard->wouldLeaveNoActiveSuperAdmin(static fn () => null))->toBeFalse()
            ->and(implode(' ', array_column(DB::getQueryLog(), 'query')))->not->toContain('user_group_user');
    } finally {
        DB::disableQueryLog();
    }
});

it('keeps the active-user query intact when it cannot enumerate native direct roles', function (): void {
    SpatieUser::query()->create(['email' => 'admin@example.test']);
    $resolver = app(EffectivePermissionResolver::class);

    foreach ([new class extends Model
    {
        protected $table = 'users';
    }, new class extends User
    {
        protected $table = 'users';
    }] as $model) {
        $query = $model->newQuery();
        expect($resolver->superAdminCandidates($query)->count())->toBe(1);
    }
});

it('evicts the resolver verdicts on commit even when the caller still holds a loaded user model', function (): void {
    config()->set('permission.teams', false);
    app(PermissionRegistrar::class)->teams = false;
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $otherUser = SpatieUser::query()->create(['email' => 'other@example.test']);
    $organisationId = (string) Str::uuid();
    $roleId = DB::table('roles')->insertGetId(['name' => 'super-admin', 'guard_name' => 'web']);
    $permissionId = DB::table('permissions')->insertGetId(['name' => 'can-show-users', 'guard_name' => 'web']);

    foreach ([$user, $otherUser] as $member) {
        $assignment = ['model_type' => $member->getMorphClass(), 'model_id' => $member->getKey(), 'organisation_id' => $organisationId];
        DB::table('model_has_roles')->insert([...$assignment, 'role_id' => $roleId]);
        DB::table('model_has_permissions')->insert([...$assignment, 'permission_id' => $permissionId]);
    }

    $resolver = app(EffectivePermissionResolver::class);
    $eraser = app(AccessEraser::class);
    $userId = (string) $user->getKey();
    $userPublicId = (string) Str::uuid();

    $scopedReport = $eraser->erase($userId, $userPublicId, AccessEraser::DELETE, organisationId: $organisationId);
    $outsideScope = ['deleted' => 0, 'anonymised' => 0, 'kept' => 1, 'reason' => 'outside_organisation_scope'];
    expect($scopedReport->stores['model_has_roles'])->toBe($outsideScope)
        ->and($scopedReport->stores['model_has_permissions'])->toBe($outsideScope);

    expect($resolver->isSuperAdmin($user))->toBeTrue()
        ->and($resolver->permissionsFor($user))->toContain('can-show-users')
        ->and($resolver->isSuperAdmin($otherUser))->toBeTrue();

    DB::beginTransaction();

    try {
        $eraser->erase($userId, $userPublicId, AccessEraser::DELETE);
        expect($resolver->isSuperAdmin($user))->toBeFalse()
            ->and($resolver->permissionsFor($user))->toBe([]);
    } finally {
        DB::rollBack();
    }

    expect($resolver->isSuperAdmin($user))->toBeTrue()
        ->and($resolver->permissionsFor($user))->toContain('can-show-users')
        ->and($resolver->isSuperAdmin($otherUser))->toBeTrue();

    $preview = $eraser->erase($userId, $userPublicId, AccessEraser::DELETE, dryRun: true);
    expect($preview->stores['cache:resolver']['deleted'])->toBe(2)
        ->and($resolver->cachedVerdictCount($user))->toBe(2);
    $report = $eraser->erase($userId, $userPublicId, AccessEraser::DELETE);

    expect($report->stores)->toBe($preview->stores)
        ->and($resolver->cachedVerdictCount($user))->toBe(0)
        ->and($resolver->cachedVerdictCount($otherUser))->toBe(1)
        ->and($resolver->isSuperAdmin($user))->toBeFalse()
        ->and($resolver->permissionsFor($user))->toBe([])
        ->and($resolver->isSuperAdmin($otherUser))->toBeTrue();
});

it('can commit the fleet erasure and the product user deletion together', function (): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $principal = app(PrincipalDirectoryContract::class)->forMember($user, (string) Str::uuid());
    $hasDispatched = false;
    Event::listen(SubjectErasedEvent::class, function () use ($user, &$hasDispatched): void {
        $hasDispatched = true;
        expect(SpatieUser::query()->find($user->getKey()))->toBeNull();
    });

    DB::transaction(function () use ($user, $principal, &$hasDispatched): void {
        app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::DELETE, [$principal->id]);
        $user->delete();
        expect($hasDispatched)->toBeFalse();
    });

    expect($hasDispatched)->toBeTrue();
});

it('discards preloaded facts for the erased subject while leaving another subject warm', function (): void {
    config()->set('permission.teams', false);
    app(PermissionRegistrar::class)->teams = false;
    $permissionId = DB::table('permissions')->insertGetId(['name' => 'can-show-users', 'guard_name' => 'web']);
    $user = SpatieUser::query()->create();
    $other = SpatieUser::query()->create();

    foreach ([$user, $other] as $subject) {
        DB::table('model_has_permissions')->insert([
            'model_type' => $subject->getMorphClass(),
            'model_id' => $subject->id,
            'permission_id' => $permissionId,
            'organisation_id' => (string) Str::uuid(),
        ]);
    }

    $resolver = app(EffectivePermissionResolver::class);
    $resolver->preload([$user, $other]);
    expect($resolver->permissionsFor($user))->toBe(['can-show-users'])
        ->and($resolver->cachedVerdictCount($user))->toBe(1);

    $report = app(AccessEraser::class)->erase((string) $user->id, (string) Str::uuid(), AccessEraser::DELETE);
    expect($report->stores['cache:resolver']['deleted'])->toBe(1)
        ->and($resolver->cachedVerdictCount($user))->toBe(0)
        ->and($resolver->cachedVerdictCount($other))->toBe(1)
        ->and($resolver->permissionsFor($user))->toBe([])
        ->and($resolver->permissionsFor($other))->toBe(['can-show-users']);
});

it('scrubs an owned principal and a separate creator reference', function (): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $organisationId = (string) Str::uuid();
    $directory = app(PrincipalDirectoryContract::class);
    $member = $directory->forMember($user, $organisationId);
    $snapshotted = $directory->createService('agent', $organisationId, 'Subject agent', $member, metadata: ['note' => 'Subject agent']);
    $owned = $directory->createService('agent', $organisationId, 'Inactive agent', $member);
    $directory->deactivate($owned, DeactivationReasonEnum::Admin);
    $deactivatedAt = $owned->refresh()->deactivated_at;
    $this->travel(1)->minutes();
    $shared = $directory->createService('service', $organisationId, 'Shared service', null, $user);

    $report = app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::DELETE, [$snapshotted->id]);

    expect($report->stores['principals']['anonymised'])->toBe(4)
        ->and($snapshotted->refresh()->metadata)->toBeNull()
        ->and($snapshotted->deactivation_reason)->toBe(DeactivationReasonEnum::OwnerDeactivated)
        ->and($snapshotted->owner_principal_id)->toBeNull()
        ->and($directory->isActive($snapshotted->id))->toBeFalse()
        ->and($owned->refresh()->deactivation_reason)->toBe(DeactivationReasonEnum::Admin)
        ->and($owned->deactivated_at->equalTo($deactivatedAt))->toBeTrue()
        ->and($owned->owner_principal_id)->toBeNull()
        ->and($shared->refresh()->created_by)->toBeNull()
        ->and($shared->name)->toBe('Shared service')
        ->and($directory->isActive($shared->id))->toBeTrue();
});

it('refuses a user key that is not a non-negative integer for an integer-keyed users model', function (string $userId): void {
    expect(fn () => app(AccessEraser::class)->erase($userId, (string) Str::uuid(), AccessEraser::DELETE))
        ->toThrow(InvalidArgumentException::class, 'Invalid access erasure user key.');
})->with(['a uuid' => fn (): string => strtoupper((string) Str::uuid()), 'negative' => '-1', 'text' => 'subject']);

it('accepts user key zero for an integer-keyed users model', function (): void {
    $report = app(AccessEraser::class)->erase('0', (string) Str::uuid(), AccessEraser::DELETE);

    expect($report->stores)->toHaveKey('principals');
});

it('refuses a users model that is not authenticatable', function (): void {
    config()->set('auth.providers.users.model', ErasurePlainUserModel::class);

    expect(fn () => app(AccessEraser::class)->erase('1', (string) Str::uuid(), AccessEraser::DELETE))
        ->toThrow(LogicException::class, 'Access erasure requires an authenticatable Eloquent users model.');
});

it('refuses a users model on another connection than the principals', function (): void {
    config()->set('database.connections.archive', ['driver' => 'sqlite', 'database' => ':memory:']);
    config()->set('auth.providers.users.model', ErasureArchiveUser::class);

    expect(fn () => app(AccessEraser::class)->erase('1', (string) Str::uuid(), AccessEraser::DELETE))
        ->toThrow(LogicException::class, 'Access erasure requires principals, users, groups and Spatie grants on the default connection.');
});

it('refuses principals on a connection that is not the default one', function (): void {
    $defaultConnection = DB::getDefaultConnection();
    config()->set('database.connections.secondary', config("database.connections.{$defaultConnection}"));
    config()->set('auth.providers.users.model', ErasureSecondaryUser::class);
    config()->set('access.principals.model', ErasureSecondaryPrincipal::class);

    expect(fn () => app(AccessEraser::class)->erase('1', (string) Str::uuid(), AccessEraser::DELETE))
        ->toThrow(LogicException::class, 'Access erasure requires principals, users, groups and Spatie grants on the default connection.');
});

it('matches upper-case organisation and principal ids', function (): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $organisationId = (string) Str::uuid();
    $directory = app(PrincipalDirectoryContract::class);
    $member = $directory->forMember($user, $organisationId);
    $otherMember = $directory->forMember($user, (string) Str::uuid());

    $report = app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::ANONYMISE, [strtoupper($member->id)], organisationId: strtoupper($organisationId));

    expect(Principal::query()->findOrFail($member->id)->user_id)->toBeNull()
        ->and(Principal::query()->findOrFail($otherMember->id)->user_id)->toBe($user->getKey())
        ->and($report->stores)->toHaveKey('cleartext:principals.id')
        ->and($report->stores['cleartext:principals.id']['kept'])->toBe($report->stores['principals']['kept']);
});

/**
 * A users model that is not authenticatable.
 */
final class ErasurePlainUserModel extends Model
{
    protected $table = 'users';
}

/**
 * A users model on another connection.
 */
final class ErasureArchiveUser extends SpatieUser
{
    protected $connection = 'archive';
}

/**
 * Users and principals on the same non-default connection.
 */
final class ErasureSecondaryUser extends SpatieUser
{
    protected $connection = 'secondary';
}

/**
 * A principal on the non-default connection.
 */
final class ErasureSecondaryPrincipal extends Principal
{
    protected $connection = 'secondary';
}

it('accepts upper-case snapshot ids and preserves unlinked records', function (): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $organisationId = (string) Str::uuid();
    $agent = app(PrincipalDirectoryContract::class)->createService('agent', $organisationId, 'Shared agent', null, metadata: ['note' => 'Shared agent']);

    app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::DELETE, [strtoupper($agent->id)]);

    expect($agent->refresh()->metadata)->toBe(['note' => 'Shared agent'])
        ->and($agent->deactivated_at)->toBeNull();
});

it('reports the membership store even when the product has no group tables', function (): void {
    Schema::drop('user_group_user');
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);

    $report = app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::DELETE);

    expect($report->stores)->toHaveKey('user_group_user');
});

it('requires committed isolation for full erasure with only direct role grants', function (): void {
    Schema::drop('user_group_user');
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $organisation = (string) Str::uuid();
    $role = DB::table('roles')->insertGetId(['name' => 'member', 'guard_name' => 'web', 'organisation_id' => $organisation]);
    DB::table('model_has_roles')->insert(['role_id' => $role, 'model_type' => $user->getMorphClass(),
        'model_id' => $user->getKey(), 'organisation_id' => $organisation]);
    $eraser = app(AccessEraser::class);
    $publicId = (string) Str::uuid();
    DB::statement('PRAGMA read_uncommitted = 1');

    try {
        expect($eraser->erase((string) $user->getKey(), $publicId, AccessEraser::DELETE, dryRun: true)->stores['model_has_roles']['deleted'])->toBe(1)
            ->and(fn () => $eraser->erase((string) $user->getKey(), $publicId, AccessEraser::DELETE))
            ->toThrow(LogicException::class, 'could read uncommitted changes')
            ->and($eraser->erase((string) $user->getKey(), $publicId, AccessEraser::DELETE, organisationId: $organisation)->stores['model_has_roles']['deleted'])->toBe(1);
    } finally {
        DB::statement('PRAGMA read_uncommitted = 0');
    }
})->skip(fn (): bool => DB::connection()->getDriverName() !== 'sqlite', 'SQLite isolation flag only');

it('erases the grants of a uuid-keyed user named in upper case', function (): void {
    config()->set('auth.providers.users.model', ErasureUuidUser::class);
    $userId = (string) Str::uuid();
    $permissionId = DB::table('permissions')->insertGetId(['name' => 'can-show-users', 'guard_name' => 'web']);
    DB::table('model_has_permissions')->insert(['permission_id' => $permissionId, 'model_type' => (new ErasureUuidUser)->getMorphClass(), 'model_id' => $userId, 'organisation_id' => (string) Str::uuid()]);

    app(AccessEraser::class)->erase(strtoupper($userId), (string) Str::uuid(), AccessEraser::DELETE);

    expect(DB::table('model_has_permissions')->count())->toBe(0);
})->skip(fn (): bool => DB::connection()->getDriverName() !== 'sqlite', "Spatie's model_id is a bigint on the server engines; SQLite stores the uuid as text");

it('still unlinks permissions when the product has no role pivot or principals table', function (): void {
    Schema::drop('principals');
    Schema::drop('model_has_roles');
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $permissionId = DB::table('permissions')->insertGetId(['name' => 'can-show-users', 'guard_name' => 'web']);
    DB::table('model_has_permissions')->insert(['permission_id' => $permissionId, 'model_type' => $user->getMorphClass(), 'model_id' => $user->getKey(), 'organisation_id' => (string) Str::uuid()]);

    $report = app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::DELETE);

    expect(DB::table('model_has_permissions')->count())->toBe(0)
        ->and($report->stores['principals']['kept'])->toBe(0)
        ->and($report->stores['principals'])->toBe($report->stores['cleartext:principals.id']);
});

/**
 * A users model keyed by UUID.
 */
final class ErasureUuidUser extends SpatieUser
{
    protected $keyType = 'string';

    public $incrementing = false;
}

it('forgets the subject as grantor of other memberships in the erased scope only', function (string $mode, bool $isDryRun): void {
    $grantor = SpatieUser::query()->create(['email' => 'grantor@example.test']);
    $member = SpatieUser::query()->create(['email' => 'member@example.test']);
    $organisationId = (string) Str::uuid();
    $groupIn = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'In scope', 'organisation_id' => $organisationId]);
    $groupOut = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'Out of scope', 'organisation_id' => (string) Str::uuid()]);
    DB::table('user_group_user')->insert([
        ['user_group_id' => $groupIn, 'user_id' => $member->getKey(), 'granted_by' => $grantor->getKey()],
        ['user_group_id' => $groupOut, 'user_id' => $member->getKey(), 'granted_by' => $grantor->getKey()],
        ['user_group_id' => $groupIn, 'user_id' => $grantor->getKey(), 'granted_by' => $grantor->getKey()],
    ]);

    $report = app(AccessEraser::class)->erase((string) $grantor->getKey(), (string) Str::uuid(), $mode, organisationId: $organisationId, dryRun: $isDryRun);
    $grantorsByGroup = DB::table('user_group_user')->where('user_id', $member->getKey())->pluck('granted_by', 'user_group_id')->all();

    expect($report->stores['user_group_user'])->toMatchArray(['deleted' => 1, 'anonymised' => 1])
        ->and($grantorsByGroup)->toEqual([$groupIn => $isDryRun ? $grantor->getKey() : null, $groupOut => $grantor->getKey()])
        ->and(DB::table('user_group_user')->where('user_id', $grantor->getKey())->exists())->toBe($isDryRun);
})->with([
    'delete' => [AccessEraser::DELETE, false],
    'anonymise' => [AccessEraser::ANONYMISE, false],
    'dry run' => [AccessEraser::DELETE, true],
]);

it('keeps a membership when the user who granted it is deleted', function (): void {
    $grantor = SpatieUser::query()->create(['email' => 'grantor@example.test']);
    $member = SpatieUser::query()->create(['email' => 'member@example.test']);
    $groupId = DB::table('user_groups')->insertGetId(['public_id' => (string) Str::uuid(), 'name' => 'Members']);
    DB::table('user_group_user')->insert(['user_group_id' => $groupId, 'user_id' => $member->getKey(), 'granted_by' => $grantor->getKey()]);

    DB::table('users')->where('id', $grantor->getKey())->delete();

    expect(DB::table('user_group_user')->where('user_id', $member->getKey())->value('granted_by'))->toBeNull();
});
