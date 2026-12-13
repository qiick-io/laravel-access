<?php

declare(strict_types=1);

namespace Qiick\Access\Principals;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use InvalidArgumentException;
use LogicException;
use Qiick\Access\Contracts\PrincipalDirectoryContract;
use Qiick\Access\Contracts\PrincipalNarrowingContract;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Contracts\ResourceRoleDelegationContract;
use Qiick\Access\Data\PrincipalData;
use Qiick\Access\Enums\DeactivationReasonEnum;
use Qiick\Access\Events\PrincipalCreatedEvent;
use Qiick\Access\Events\PrincipalDeactivatedEvent;
use Qiick\Access\Laravel\MigrationSettings;
use Qiick\Access\Resources\ResourceDelegationService;
use Qiick\Access\Resources\ResourceEpochService;
use Qiick\Access\SuperAdminMutex;

/**
 * PrincipalDirectoryContract over the package principals table.
 *
 * Race safety: creation goes through createOrFirst(), so a concurrent insert
 * that wins the unique index (membership or instance singleton) is returned
 * instead of failing. Owner chains are walked at most eight principals deep
 * (the principal and its owners): a deeper or cyclic chain is refused on
 * creation and inactive at use time.
 *
 * @api
 *
 * @phpstan-import-type PrincipalState from PrincipalNarrowingContract
 */
final class EloquentPrincipalDirectory implements PrincipalDirectoryContract
{
    public function __construct(
        private readonly DatabaseManager $database,
        private readonly Dispatcher $events,
        private readonly ConfigRepository $config,
    ) {}

    public function forMember(Authenticatable $user, ?string $organisationId, bool $isProvisioning = false): Principal
    {
        $organisationId = $this->normalisedOrganisationId($organisationId);

        if ($this->config->get('access.resource_grants.enabled') !== true) {
            return $this->persistMember($user, $organisationId);
        }

        $connection = $this->erasureConnection();
        SuperAdminMutex::assertCommittedIsolation($connection);

        return $connection->transaction(function () use ($connection, $user, $organisationId, $isProvisioning): Principal {
            SuperAdminMutex::acquire($connection, shouldAdvance: false);
            $existing = $this->query()->where('type', 'user')->where('organisation_id', $organisationId)
                ->where('user_id', $user->getAuthIdentifier())->lockForUpdate()->first();

            if ($existing !== null && $existing->deactivation_reason !== DeactivationReasonEnum::Offboarded) {
                $this->assertNotErased($existing);

                return $existing;
            }

            SuperAdminMutex::acquire($connection);
            $containment = app(ResourceDelegationService::class);
            $grantor = $containment->authorize($organisationId, 'principal-activation', $isProvisioning);

            if (! $isProvisioning) {
                $containment->assertMembership($connection, $user, $organisationId, $existing, $grantor);
            }

            app(ResourceRoleDelegationContract::class)->assertPrincipalActivation($user, $organisationId, $existing?->id);
            $principal = $this->persistMember($user, $organisationId);
            ResourceEpochService::advance($connection, $organisationId, 'principal', $principal->id);
            $priorState = $existing === null ? null : ['public_id' => $existing->id, 'organisation_id' => $organisationId,
                'deactivated_at' => $existing->deactivated_at?->toIso8601ZuluString()];
            app(ResourceGrantGovernanceContract::class)->record($connection, 'principal-activation', $priorState, [
                'public_id' => $principal->id, 'organisation_id' => $organisationId, 'deactivated_at' => null, 'is_provisioning' => $isProvisioning,
            ]);

            return $principal;
        });
    }

    private function persistMember(Authenticatable $user, ?string $organisationId): Principal
    {

        // The membership unique index makes this idempotent under concurrency.
        $principal = Principal::unguarded(fn (): Principal => $this->query()->createOrFirst(
            ['type' => 'user', 'user_id' => $user->getAuthIdentifier(), 'organisation_id' => $organisationId],
            ['name' => $this->displayName($user)],
        ));

        $this->assertNotErased($principal);

        // Only an offboarding is undone by a new membership: an admin, owner
        // or expiry deactivation outlives the next login. The
        // conditional update cannot undo an erasure committed meanwhile.
        $this->query()->whereKey($principal->id)
            ->where('deactivation_reason', DeactivationReasonEnum::Offboarded->value)
            ->update(['deactivated_at' => null, 'deactivation_reason' => null]);

        return $this->announceIfCreated($principal->refresh());
    }

    private function assertNotErased(Principal $principal): void
    {
        if ($principal->deactivation_reason === DeactivationReasonEnum::Erased) {
            throw new LogicException('The principal was erased and cannot be reactivated; a new principal needs a new decision (C17).');
        }
    }

    public function createService(
        string $type,
        ?string $organisationId,
        string $name,
        ?Principal $owner = null,
        ?Authenticatable $createdBy = null,
        array $metadata = [],
    ): Principal {
        if ($type === 'user') {
            throw new InvalidArgumentException('Membership principals are created with forMember().');
        }

        if (in_array($type, MigrationSettings::instanceTypes(), true)) {
            throw new InvalidArgumentException("Instance principals of type [{$type}] are created with instance().");
        }

        if (! in_array($type, $this->configuredTypes(), true)) {
            throw new InvalidArgumentException("Principal type [{$type}] is not listed in access.principals.types.");
        }

        $organisationId = $this->normalisedOrganisationId($organisationId);

        $create = function () use ($type, $organisationId, $name, $owner, $createdBy, $metadata): Principal {
            if ($owner !== null) {
                $this->assertUsableOwner($owner, $organisationId);
            }

            $principal = Principal::unguarded(fn (): Principal => $this->query()->create([
                'type' => $type,
                'organisation_id' => $organisationId,
                'name' => $name,
                'owner_principal_id' => $owner?->id,
                'created_by' => $createdBy?->getAuthIdentifier(),
                'metadata' => $metadata,
            ]));

            return $this->announceIfCreated($principal);
        };

        if ($owner === null || ! $this->shouldUseLifecycleMutex()) {
            return $create();
        }

        $connection = $this->erasureConnection();
        SuperAdminMutex::assertCommittedIsolation($connection);

        return $connection->transaction(function () use ($connection, $create): Principal {
            // Validate and insert under the same mutex as the narrowing sweep.
            SuperAdminMutex::acquire($connection);

            return $create();
        });
    }

    public function instance(string $type, string $name): Principal
    {
        // Instance types exist only with required organisations, so the
        // singleton index always backs this.
        if (! in_array($type, MigrationSettings::instanceTypes(), true)) {
            throw new InvalidArgumentException("Principal type [{$type}] is not listed in access.principals.instance_types.");
        }

        if ($this->query()->where('type', $type)->whereNull('organisation_id')->whereNotNull('user_id')->exists()) {
            throw new LogicException("An instance-level [{$type}] principal has a user; the organisation rule is missing from the schema.");
        }

        // Read first so repeated calls do not hit the unique index (logged
        // violations on PostgreSQL); the singleton index makes the
        // insert idempotent under concurrency, returning a winning insert.
        $principal = $this->query()->where('type', $type)->whereNull('organisation_id')->first()
            ?? Principal::unguarded(fn (): Principal => $this->query()->createOrFirst(['type' => $type], ['name' => $name]));

        return $this->announceIfCreated($principal);
    }

    public function markErased(Principal $principal): void
    {
        $this->deactivatePrincipal($principal, DeactivationReasonEnum::Erased, shouldMarkErased: true);
    }

    public function deactivate(Principal $principal, DeactivationReasonEnum $reason): void
    {
        $this->deactivatePrincipal($principal, $reason, shouldMarkErased: false);
    }

    /** Apply the state transition and ownership cascade on the same connection. */
    private function deactivatePrincipal(Principal $principal, DeactivationReasonEnum $reason, bool $shouldMarkErased): void
    {
        // On the principal model's connection, so the cascade is atomic where
        // the rows live, not on the default connection.
        $connection = $this->erasureConnection();
        $usesResourcePerimeter = $this->config->get('access.resource_grants.enabled') === true;
        $shouldUseLifecycleMutex = $this->shouldUseLifecycleMutex();

        if ($shouldUseLifecycleMutex) {
            SuperAdminMutex::assertCommittedIsolation($connection);
        }

        $connection->transaction(function () use ($principal, $reason, $shouldMarkErased, $connection, $usesResourcePerimeter, $shouldUseLifecycleMutex): void {
            if ($shouldUseLifecycleMutex) {
                SuperAdminMutex::acquire($connection);
            }

            $principalQuery = $this->query()->whereKey($principal->id);
            $storedPrincipal = (clone $principalQuery)->lockForUpdate()->firstOrFail();
            $cutoff = now('UTC');

            if ($shouldMarkErased) {
                if ($storedPrincipal->type !== 'user') {
                    throw new InvalidArgumentException('markErased() requires a principal of type [user].');
                }

                $cutoff = $storedPrincipal->deactivated_at ?? $cutoff;
                $principalQuery->where(function (Builder $query): void {
                    $query->whereNull('deactivation_reason')->orWhere('deactivation_reason', '!=', DeactivationReasonEnum::Erased->value);
                });
            } else {
                $principalQuery->whereNull('deactivated_at');
            }

            $ownedIds = $this->ownedIds($storedPrincipal->id);
            $ownedPrincipals = $this->query()->whereKey($ownedIds)->orderBy('id')->lockForUpdate()->get();
            $before = $this->narrowingSnapshot([$storedPrincipal, ...$ownedPrincipals]);
            $changed = $principalQuery->update(['deactivated_at' => $cutoff, 'deactivation_reason' => $reason->value]);
            $activeDescendants = $ownedPrincipals->whereNull('deactivated_at');
            $this->query()->whereKey($activeDescendants->modelKeys())->update([
                'deactivated_at' => now('UTC'),
                'deactivation_reason' => DeactivationReasonEnum::OwnerDeactivated->value,
            ]);

            if ($usesResourcePerimeter) {
                if ($changed > 0) {
                    ResourceEpochService::advance($connection, $storedPrincipal->organisation_id, 'principal', $storedPrincipal->id);
                }

                foreach ($activeDescendants as $descendant) {
                    ResourceEpochService::advance($connection, $descendant->organisation_id, 'principal', $descendant->id);
                }
            }

            $storedPrincipal->refresh();
            $this->notifyNarrowing($connection, $before, [$storedPrincipal, ...$ownedPrincipals->fresh()->all()]);
            $principal->refresh();

            // Capture the stored reason even when the guarded update did nothing.
            // Register here so Laravel attaches the callback to this connection's transaction.
            $event = new PrincipalDeactivatedEvent(PrincipalData::fromPrincipal($principal), $principal->deactivation_reason ?? $reason, $ownedIds);
            $connection->afterCommit(fn () => $this->events->dispatch($event));
        });
    }

    /** @internal A product mirror requires the lifecycle mutex even without resource grants. */
    public function shouldUseLifecycleMutex(): bool
    {
        return $this->config->get('access.resource_grants.enabled') === true
            || ! (app(PrincipalNarrowingContract::class) instanceof NoPrincipalNarrowingService);
    }

    /**
     * Keep only the public lifecycle references a product can use to retire its mirror.
     *
     * @param  iterable<Principal>  $principals
     * @return array<string, array<string, PrincipalState>>
     */
    private function narrowingSnapshot(iterable $principals): array
    {
        $statesByOrganisation = [];

        foreach ($principals as $principal) {
            $statesByOrganisation[$principal->organisation_id ?? ''][$principal->id] = [
                'type' => $principal->type,
                'owner_principal_id' => $principal->owner_principal_id,
                'deactivated_at' => $principal->deactivated_at?->toIso8601ZuluString(),
                'deactivation_reason' => $principal->deactivation_reason,
            ];
        }

        return $statesByOrganisation;
    }

    /**
     * @param  array<string, array<string, PrincipalState>>  $before
     * @param  iterable<Principal>  $principals
     */
    private function notifyNarrowing(Connection $connection, array $before, iterable $principals): void
    {
        $hook = app(PrincipalNarrowingContract::class);
        $after = $this->narrowingSnapshot($principals);

        foreach ($before as $organisationKey => $states) {
            $hook->narrow($connection, $organisationKey === '' ? null : $organisationKey, $states, $after[$organisationKey]);
        }
    }

    /** @internal The fleet eraser shares the directory's configured model and transaction. */
    public function erasureConnection(): Connection
    {
        return $this->database->connection($this->query()->getModel()->getConnectionName());
    }

    /**
     * Direct principal and ownership links establish whose grant data may be read.
     * Call before unlinking the principals in the erasure transaction.
     *
     * @internal
     *
     * @return list<string>
     */
    public function resourceGrantSubjectIds(int|string $userId, ?string $organisationId): array
    {
        $roots = [];

        foreach ($this->subjectPrincipals($userId, [], $organisationId)->useWritePdo()->pluck('id') as $principalId) {
            if (is_string($principalId)) {
                $roots[] = $principalId;
            }
        }

        $owned = array_merge([], ...array_map(fn (string $principalId): array => $this->ownedIds($principalId, $organisationId), $roots));

        return array_values(array_unique([...$roots, ...$owned]));
    }

    /**
     * Scrubs principal data while retaining its UUID for the audit and credential foreign keys.
     * Call within the erasure transaction after acquiring the lifecycle mutex when required.
     *
     * @internal
     *
     * @param  list<string>  $publicIds
     * @return array{anonymised: int, tombstones: int}
     */
    public function erasePrincipals(int|string $userId, array $publicIds, ?string $organisationId, bool $isDryRun): array
    {
        $principals = $this->subjectPrincipals($userId, $publicIds, $organisationId)->lockForUpdate()->get();
        $principalIds = $principals->modelKeys();
        $ownedIdsByPrincipal = [];
        $anonymised = 0;

        foreach ($principals as $principal) {
            $ownedIdsByPrincipal[$principal->id] = $this->ownedIds($principal->id, $organisationId);
        }

        // The ownership links identify the erased person. Scrub the entire subtree
        // in this transaction so retries need no copy of the old owner graph.
        $ownedIds = array_merge(...array_values($ownedIdsByPrincipal));
        $ownedPrincipals = $this->query()->whereIn('id', array_diff($ownedIds, $principalIds))
            ->orderBy('id')->lockForUpdate()->get();
        $affectedPrincipals = [...$principals, ...$ownedPrincipals];
        $before = $isDryRun ? [] : $this->narrowingSnapshot($affectedPrincipals);

        foreach ($principals as $principal) {
            if ($this->scrubPrincipal($principal, $userId, DeactivationReasonEnum::Erased, $isDryRun)) {
                $anonymised++;
            }
        }

        foreach ($ownedPrincipals as $principal) {
            if ($this->scrubPrincipal($principal, $userId, DeactivationReasonEnum::OwnerDeactivated, $isDryRun)) {
                $anonymised++;
            }
        }

        if (! $isDryRun) {
            $this->notifyNarrowing($this->erasureConnection(), $before, $affectedPrincipals);
        }

        // The person may have created principals they do not own. Preserve those
        // accounts and explicitly unlink their creator before the user is deleted.
        $creatorReferences = $this->createdPrincipals($userId, $organisationId, [...$principalIds, ...$ownedIds]);
        $anonymised += $isDryRun ? $creatorReferences->count() : $creatorReferences->toBase()->update(['created_by' => null]);

        return ['anonymised' => $anonymised, 'tombstones' => $principals->count()];
    }

    /**
     * The person's principals, read without writing: the ones linked to
     * them by the stored user_id and the ones those own down the chain in full, and the
     * ones they only created as a reference (id, type, when), without that
     * record's data. Each row names its relation to the person; user ids
     * stay out (the export is keyed by public ids), metadata is its JSON text.
     * Ownership comes only from the stored links, never from ids a caller
     * supplies: a supplied id could name someone else's principal.
     *
     * @internal The fleet exporter reads what the eraser writes.
     *
     * @return list<array<string, scalar|null>>
     */
    public function exportPrincipals(int|string $userId, ?string $organisationId): array
    {
        $principals = $this->subjectPrincipals($userId, [], $organisationId)->get();
        $principalIds = $principals->modelKeys();
        $ownedIds = array_merge([], ...array_map(fn (string $principalId): array => $this->ownedIds($principalId, $organisationId), $principalIds));
        $rows = [];

        foreach ([
            'subject' => $principals,
            'owned' => $this->query()->whereIn('id', array_diff($ownedIds, $principalIds))->orderBy('id')->get(),
        ] as $relation => $relatedPrincipals) {
            foreach ($relatedPrincipals as $principal) {
                $rows[] = [
                    'id' => $principal->id,
                    'relation' => $relation,
                    'type' => $principal->type,
                    'name' => $principal->name,
                    'organisation_id' => $principal->organisation_id,
                    'owner_principal_id' => $principal->owner_principal_id,
                    'expires_at' => $principal->expires_at?->toIso8601ZuluString(),
                    'deactivated_at' => $principal->deactivated_at?->toIso8601ZuluString(),
                    'deactivation_reason' => $principal->deactivation_reason?->value,
                    'source' => $principal->source,
                    'source_connection_public_id' => $principal->source_connection_public_id,
                    'external_id' => $principal->external_id,
                    'metadata' => $principal->metadata === null ? null : json_encode($principal->metadata, JSON_THROW_ON_ERROR),
                    'created_at' => $principal->created_at?->toIso8601ZuluString(),
                ];
            }
        }

        // Created for someone else: a reference to what the person did and
        // when, never the record's own data.
        foreach ($this->createdPrincipals($userId, $organisationId, [...$principalIds, ...$ownedIds])->orderBy('id')->get() as $principal) {
            $rows[] = [
                'id' => $principal->id,
                'relation' => 'created',
                'type' => $principal->type,
                'created_at' => $principal->created_at?->toIso8601ZuluString(),
            ];
        }

        return $rows;
    }

    /**
     * The subject's own principals: linked to the user or named by public id.
     *
     * @param  list<string>  $publicIds
     * @return Builder<Principal>
     */
    private function subjectPrincipals(int|string $userId, array $publicIds, ?string $organisationId): Builder
    {
        return $this->query()
            ->when($organisationId !== null, fn (Builder $query) => $query->where('organisation_id', $organisationId))
            ->where(fn (Builder $query) => $query->where('user_id', $userId)->orWhereIn('id', $publicIds))
            ->orderBy('id');
    }

    /**
     * Principals the person created without owning them.
     *
     * @param  list<string>  $excludedIds  the subject's own principals and their owned subtree
     * @return Builder<Principal>
     */
    private function createdPrincipals(int|string $userId, ?string $organisationId, array $excludedIds): Builder
    {
        return $this->query()->where('created_by', $userId)
            ->when($organisationId !== null, fn (Builder $query) => $query->where('organisation_id', $organisationId))
            ->whereNotIn('id', $excludedIds);
    }

    /** Writes a tombstone without model events that could expose the original fields. */
    private function scrubPrincipal(Principal $principal, int|string $userId, DeactivationReasonEnum $reason, bool $isDryRun): bool
    {
        $isSubject = $reason === DeactivationReasonEnum::Erased;
        $principal->forceFill([
            'owner_principal_id' => null,
            'name' => $isSubject ? 'Erased user' : 'Erased owner',
            'source' => null,
            'source_connection_public_id' => null,
            'external_id' => null,
            'metadata' => null,
            'deactivated_at' => $principal->deactivated_at ?? now('UTC'),
            'deactivation_reason' => $isSubject ? $reason : ($principal->deactivation_reason ?? $reason),
        ]);

        if ($isSubject) {
            $principal->user_id = null;
        }

        if ((string) $principal->created_by === (string) $userId) {
            $principal->created_by = null;
        }

        if (! $principal->isDirty()) {
            return false;
        }

        if (! $isDryRun) {
            if ($this->config->get('access.resource_grants.enabled') === true) {
                ResourceEpochService::advance($this->erasureConnection(), $principal->organisation_id, 'principal', $principal->id);
            }

            $principal->saveQuietly();
        }

        return true;
    }

    public function isActive(string $principalId): bool
    {
        return $this->activeOwnerChain($principalId) !== null;
    }

    public function activeOwnerChain(string $principalId): ?array
    {
        $chain = [];
        $nextId = $principalId;

        // A cycle never reaches a principal without owner, so it runs out of steps.
        for ($step = 0; $nextId !== null && $step < $this->maxOwnerChain(); $step++) {
            $principal = $this->query()->whereKey($nextId)->first();

            if ($principal === null || ! $this->isUsable($principal)) {
                return null;
            }

            $chain[] = $principal;
            $nextId = $principal->owner_principal_id;
        }

        return $nextId === null ? $chain : null;
    }

    private function isUsable(Principal $principal): bool
    {
        return $principal->deactivated_at === null
            && ($principal->expires_at === null || $principal->expires_at->isFuture())
            && ($principal->type !== 'user' || $principal->user_id !== null)
            && $this->isAllowedAtItsLevel($principal);
    }

    /**
     * Fails closed on an instance-level row the organisation rule forbids,
     * even if the schema lost the rule.
     */
    private function isAllowedAtItsLevel(Principal $principal): bool
    {
        if ($principal->organisation_id !== null || ! MigrationSettings::isOrganisationRequired()) {
            return true;
        }

        return $principal->user_id === null && in_array($principal->type, MigrationSettings::instanceTypes(), true);
    }

    /**
     * @throws InvalidArgumentException when the owner is in another organisation,
     *                                  inactive, or its chain is too deep or cyclic
     */
    private function assertUsableOwner(Principal $owner, ?string $organisationId): void
    {
        // Ownership never crosses tenants (API1, BOLA). The stored
        // organisation counts, never the in-memory model.
        if ($this->query()->whereKey($owner->id)->value('organisation_id') !== $organisationId) {
            throw new InvalidArgumentException('A principal can only be owned by a principal of the same organisation.');
        }

        if (! $this->isOwnerChainShort($owner->id)) {
            throw new InvalidArgumentException('The owner chain is cyclic or deeper than eight principals.');
        }

        if (! $this->isActive($owner->id)) {
            throw new InvalidArgumentException('The owner principal is not active.');
        }
    }

    /**
     * UUIDs compare case-insensitively on PostgreSQL and MySQL but not on
     * SQLite, so one membership must never split by letter case.
     *
     * @throws InvalidArgumentException when organisations are required and none is given
     */
    private function normalisedOrganisationId(?string $organisationId): ?string
    {
        if ($organisationId === null && MigrationSettings::isOrganisationRequired()) {
            throw new InvalidArgumentException('An organisation is required for this principal (access.principals.organisation_required).');
        }

        return $organisationId === null ? null : strtolower($organisationId);
    }

    /**
     * The principal and its owners.
     */
    private function maxOwnerChain(): int
    {
        return 8;
    }

    /**
     * Whether a new principal owned by $ownerId stays within the chain limit:
     * the owner's chain must end within one step less. A cycle never ends.
     */
    private function isOwnerChainShort(string $ownerId): bool
    {
        $nextId = $ownerId;

        for ($step = 1; $nextId !== null && $step < $this->maxOwnerChain(); $step++) {
            $nextId = $this->query()->whereKey($nextId)->value('owner_principal_id');
        }

        return $nextId === null;
    }

    /**
     * Every principal owned directly or transitively, breadth first, each once.
     *
     * @return list<string>
     */
    private function ownedIds(string $principalId, ?string $organisationId = null): array
    {
        $ownedIds = [];
        $frontier = [$principalId];

        while ($frontier !== []) {
            $children = array_values(array_filter(
                $this->query()->whereIn('owner_principal_id', $frontier)
                    ->when($organisationId !== null, fn (Builder $query) => $query->where('organisation_id', $organisationId))
                    ->orderBy('created_at')->orderBy('id')->pluck('id')->all(),
                'is_string',
            ));
            $frontier = array_values(array_diff($children, $ownedIds, [$principalId]));
            $ownedIds = [...$ownedIds, ...$frontier];
        }

        return $ownedIds;
    }

    private function announceIfCreated(Principal $principal): Principal
    {
        if ($principal->wasRecentlyCreated) {
            $this->events->dispatch(new PrincipalCreatedEvent(PrincipalData::fromPrincipal($principal)));
        }

        return $principal;
    }

    /**
     * @return array<mixed>
     */
    private function configuredTypes(): array
    {
        $types = $this->config->get('access.principals.types', []);

        return is_array($types) ? $types : [];
    }

    private function displayName(Authenticatable $user): string
    {
        foreach (['name', 'email'] as $attribute) {
            $value = $user instanceof Model ? $user->getAttribute($attribute) : null;

            if (is_string($value) && $value !== '') {
                return $value;
            }
        }

        return 'User';
    }

    /**
     * @return Builder<Principal>
     */
    private function query(): Builder
    {
        $modelClass = $this->config->get('access.principals.model', Principal::class);

        if (! is_string($modelClass) || ! is_a($modelClass, Principal::class, true)) {
            throw new LogicException('access.principals.model must be Qiick\Access\Principals\Principal or a subclass.');
        }

        return $modelClass::query();
    }
}
