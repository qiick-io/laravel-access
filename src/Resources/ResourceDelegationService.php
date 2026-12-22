<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Str;
use LogicException;
use Qiick\Access\Contracts\PerimeterActorResolverContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\GrantSubjectEnum;
use Qiick\Access\Groups\UserGroup;
use Qiick\Access\Laravel\MigrationSettings;
use Qiick\Access\Principals\Principal;

/**
 * Upper-bounds delegations by complete, verified live authority in the same
 * write transaction. Product policy may restrict this proof further.
 *
 * @phpstan-type StoredGrant object{subject_kind: string, principal_id: ?string, user_group_id: ?int, role_id: ?int, audience: ?string, organisation_id: ?string, resource_type: string, scope_kind: string, scope_public_id: ?string, action_kind: string, action_key: string, action_version: int, constraints: string, predicate_digest: string, starts_at: ?string, expires_at: ?string}
 *
 * @internal
 */
final readonly class ResourceDelegationService
{
    public function __construct(
        private ResourceGrantGovernanceContract $governance,
        private PerimeterActorResolverContract $actors,
        private PerimeterSubjectsService $subjects,
        private ResourceRegistryService $registry,
        private ResourceGrantContainmentService $containment,
        private ResourceGrantTermsService $terms,
    ) {}

    /** A credential or an unidentified requester cannot invoke the trusted write path. */
    public function roleWriter(ActorContextData $actor, bool $isProvisioning): ?Authenticatable
    {
        if ($actor->isApiActor() || ($actor->user === null && ! $isProvisioning)) {
            throw new LogicException('Role and group writes require a bound human actor or approved provisioning.');
        }

        return $actor->user;
    }

    /**
     * The caller fixes the provisioning mode in trusted server code. Approval
     * of an ordinary admin operation never doubles as provisioning approval.
     */
    public function authorize(?string $boundary, string $operation, bool $isProvisioning): int|string|null
    {
        $grantor = $this->governance->authorize($boundary, $isProvisioning ? 'provision-'.$operation : $operation);

        if (! $isProvisioning && $grantor === null) {
            throw new LogicException('Delegation requires an authenticated human grantor.');
        }

        return $grantor;
    }

    public function assertGrant(Connection $database, ResourceGrantData $proposed, int|string|null $grantor): void
    {
        if ($grantor === null || $database->transactionLevel() < 1) {
            throw new LogicException('Delegation requires the authenticated grantor and a guarded write transaction.');
        }

        $resource = $this->registry->find($proposed->resourceType);
        $actions = $proposed->bundleVersion === null
            ? [$proposed->actionKey]
            : ($resource?->bundles[$proposed->actionKey.'@'.$proposed->bundleVersion] ?? []);

        if ($resource === null || $actions === []
            || ! $database->table('resource_grant_registry')->where('id', 1)->where('revision', $this->registry->revision)->exists()) {
            throw new LogicException('This authority requires approved resource provisioning.');
        }

        $instant = now('UTC')->format('Y-m-d H:i:s');

        foreach ($actions as $action) {
            $actor = $this->actors->resolve(new PerimeterRequestData($proposed->resourceType, $action, $proposed->organisationId, $proposed->scope));

            if ($actor === null || ! Str::isUuid($actor->principalId) || $actor->organisationId !== $proposed->organisationId || $actor->isCredential
                || $actor->isDelegated || $actor->ceilingPrincipalId !== null) {
                throw new LogicException('The verified actor cannot delegate this resource authority.');
            }

            $chain = $this->subjects->chain($database, $actor->principalId, $actor->organisationId, $instant);
            $human = $chain[0] ?? null;

            if (count($chain) !== 1 || $human === null || $human['type'] !== 'user' || (string) $human['user'] !== (string) $grantor) {
                throw new LogicException('Delegation requires the current authenticated human principal.');
            }

            if ($human['expires'] !== null && ($proposed->expiresAt === null
                || new DateTimeImmutable($human['expires'], new DateTimeZone('UTC')) < $proposed->expiresAt)) {
                throw new LogicException('The grant cannot outlive its delegating principal.');
            }

            $alias = 'delegable_grant';
            $authority = $database->table('resource_grants as '.$alias)
                ->where("{$alias}.organisation_id", $proposed->organisationId)
                ->where("{$alias}.resource_type", $proposed->resourceType)
                ->where("{$alias}.action_key", $proposed->actionKey)
                ->where("{$alias}.action_kind", $proposed->bundleVersion === null ? 'single' : 'bundle')
                ->where("{$alias}.action_version", $proposed->bundleVersion ?? 1)
                ->where("{$alias}.schema_version", 1)
                ->whereNull("{$alias}.revoked_at")
                ->where(fn (Builder $window): Builder => $window->whereNull("{$alias}.starts_at")->orWhere("{$alias}.starts_at", '<=', $instant))
                ->where(fn (Builder $window): Builder => $window->whereNull("{$alias}.expires_at")->orWhere("{$alias}.expires_at", '>', $instant));
            $this->subjects->apply($authority, $actor, $human['id'], $human['user'], $instant, $alias, $proposed);
            $this->subjects->provenance($authority, $human['id'], $proposed->organisationId, $alias);

            if ((clone $authority)->where("{$alias}.effect", '<>', GrantEffectEnum::Allow->value)->exists()
                || ! $this->hasCoveringGrant($database, $authority->where("{$alias}.effect", GrantEffectEnum::Allow->value), $proposed)) {
                throw new LogicException('The change exceeds the grantor’s live delegable resource authority.');
            }
        }
    }

    /** @param array<int, int> $roleIds */
    public function assertRoles(Connection $database, ?string $boundary, array $roleIds, int|string|null $grantor): void
    {
        $this->assertReachable($this->potential($database, $boundary)->where('subject_kind', 'role')->whereIn('role_id', $roleIds), $database, $grantor);
    }

    /** @param list<int> $roleIds */
    public function assertGroup(Connection $database, UserGroup $group, string $operation, array $roleIds, int|string|null $grantor): void
    {
        $currentRoles = $group->roles()->allRelatedIds()->all();

        if ($operation === 'group-role-sync') {
            $this->assertRoles($database, $group->organisation_id, array_diff($roleIds, $currentRoles), $grantor);

            return;
        }

        $reachable = $this->potential($database, $group->organisation_id)->where(function (Builder $subjects) use ($group, $currentRoles): void {
            $subjects->where(fn (Builder $groups): Builder => $groups->where('subject_kind', 'group')->where('user_group_id', $group->getKey()))
                ->orWhere(fn (Builder $roles): Builder => $roles->where('subject_kind', 'role')->whereIn('role_id', $currentRoles));
        });
        $this->assertReachable($reachable, $database, $grantor);
    }

    public function assertMembership(Connection $database, Authenticatable $user, ?string $boundary, ?Principal $principal, int|string|null $grantor): void
    {
        $userKey = $user->getAuthIdentifier();

        if (! is_int($userKey) && ! is_string($userKey)) {
            throw new LogicException('A persisted user is required for resource enrollment.');
        }

        // Include scheduled memberships and any audience this principal can
        // become eligible for. Signup policy can be approved in provisioning.
        $groups = $database->table('user_group_user')->join('user_groups', 'user_groups.id', '=', 'user_group_user.user_group_id')
            ->where('user_group_user.user_id', $userKey)->where('user_groups.organisation_id', $boundary)
            ->whereNull('user_groups.deleted_at')->select('user_groups.id');
        $groupRoles = $database->table('user_group_role')->whereIn('user_group_id', $groups)->select('role_id');
        $teamColumn = config()->string('permission.column_names.team_foreign_key', 'team_id');
        $modelColumn = config()->string('permission.column_names.model_morph_key', 'model_id');
        $roleColumn = config('permission.column_names.role_pivot_key') ?: 'role_id';

        if (! is_string($roleColumn)) {
            throw new LogicException('The direct role pivot registration is invalid.');
        }

        $model = MigrationSettings::userModel();
        $directRoles = $database->table(config()->string('permission.table_names.model_has_roles', 'model_has_roles'))
            ->where($modelColumn, $userKey)->where('model_type', (new $model)->getMorphClass())->select($roleColumn);

        if (config('permission.teams') === true) {
            $directRoles->where($teamColumn, $boundary);
        }

        $potential = $this->potential($database, $boundary)->where(function (Builder $grants) use ($principal, $groups, $groupRoles, $directRoles): void {
            $grants->where('subject_kind', 'audience')
                ->orWhereIn('user_group_id', $groups)->orWhereIn('role_id', $groupRoles)->orWhereIn('role_id', $directRoles);

            if ($principal !== null) {
                $grants->orWhere('principal_id', $principal->id);
            }
        });
        $this->assertReachable($potential, $database, $grantor);
    }

    private function potential(Connection $database, ?string $boundary): Builder
    {
        return $database->table('resource_grants')->where('organisation_id', $boundary)
            ->where('schema_version', 1)->where('effect', GrantEffectEnum::Allow->value)->whereNull('revoked_at')
            ->where(fn (Builder $window): Builder => $window->whereNull('expires_at')->orWhere('expires_at', '>', now('UTC')->format('Y-m-d H:i:s')));
    }

    private function assertReachable(Builder $potential, Connection $database, int|string|null $grantor): void
    {
        /** @var iterable<StoredGrant> $rows */
        $rows = $potential->lazyById(100);

        foreach ($rows as $row) {
            $this->assertGrant($database, $this->decode($database, $row), $grantor);
        }
    }

    private function hasCoveringGrant(Connection $database, Builder $authority, ResourceGrantData $proposed): bool
    {
        $count = $authority->getConnection()->table('resource_grant_terms')->selectRaw('count(*)')
            ->whereColumn('grant_id', 'delegable_grant.id');
        $authority->where('delegable_grant.term_count', '>', 0)->where('delegable_grant.term_count', '=', $count);

        /** @var iterable<StoredGrant> $rows */
        $rows = $authority->lazyById(100, 'delegable_grant.id', 'id');

        foreach ($rows as $row) {
            if ($this->containment->covers($this->decode($database, $row), $proposed)) {
                return true;
            }
        }

        return false;
    }

    /** @param StoredGrant $row */
    private function decode(Connection $database, object $row): ResourceGrantData
    {
        $kind = GrantSubjectEnum::from($row->subject_kind);
        $subject = match ($kind) {
            GrantSubjectEnum::Principal => $row->principal_id,
            GrantSubjectEnum::Group => $row->user_group_id,
            GrantSubjectEnum::Role => $row->role_id,
            GrantSubjectEnum::Audience => $row->audience,
        };
        $constraints = json_decode($row->constraints, true, flags: JSON_THROW_ON_ERROR);

        if ($subject === null || ! is_array($constraints) || ! str_starts_with(ltrim($row->constraints), '{')) {
            throw new LogicException('A stored delegation predicate is invalid.');
        }

        foreach (array_keys($constraints) as $constraint) {
            if (! is_string($constraint)) {
                throw new LogicException('A stored delegation constraint name is invalid.');
            }
        }

        /** @var array<string, mixed> $constraints */
        $canonical = $this->terms->encode($this->registry->find($row->resource_type), $constraints)['canonical'];

        if (! hash_equals($row->predicate_digest, ResourceGrantTermsService::digest($canonical))) {
            throw new LogicException('A stored delegation predicate does not match its indexed terms.');
        }

        $zone = new DateTimeZone('UTC');

        return new ResourceGrantData(
            $kind, ResourceGrantSnapshotService::subject($database, $kind, $subject), $row->organisation_id, $row->resource_type, new ResourceScopeData($row->scope_kind, $row->scope_public_id),
            $row->action_key, GrantEffectEnum::Allow, $constraints, $row->action_kind === 'bundle' ? $row->action_version : null,
            $row->starts_at === null ? null : new DateTimeImmutable($row->starts_at, $zone),
            $row->expires_at === null ? null : new DateTimeImmutable($row->expires_at, $zone),
        );
    }
}
