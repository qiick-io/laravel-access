<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Data\ResourceRelationData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\GrantSubjectEnum;
use Qiick\Access\Events\ResourceGrantCreatedEvent;
use Qiick\Access\Events\ResourceGrantRevokedEvent;
use Qiick\Access\SuperAdminMutex;
use RuntimeException;

/** Atomic resource grant issuance, replacement and revocation.
 *
 * @api
 */
final readonly class WriteResourceGrantAction
{
    /** @internal Resolve the service from the container. */
    public function __construct(
        private DatabaseManager $database,
        private ResourceRegistryService $registry,
        private ResourceGrantTermsService $terms,
        private ResourceGrantGovernanceContract $governance,
        private Dispatcher $events,
        private ResourceDelegationService $delegation,
    ) {}

    /**
     * Replaying a source revision reuses the active grant ID or returns null
     * when that revision was retired. It never restores a revoked grant.
     */
    public function create(ResourceGrantData $grant, bool $isProvisioning = false): ?string
    {
        return $this->withinTransaction(fn (Connection $database): ?string => $this->write($database, $grant, $isProvisioning));
    }

    public function revoke(string $publicId, ?string $organisationId, string $reason): bool
    {
        return $this->withinTransaction(fn (Connection $database): bool => $this->revokeGrant($database, $publicId, $organisationId, $reason));
    }

    public function replace(string $publicId, ResourceGrantData $grant, string $reason, bool $isProvisioning = false): string
    {
        return $this->withinTransaction(function (Connection $database) use ($publicId, $grant, $reason, $isProvisioning): string {
            if (! $this->revokeGrant($database, $publicId, $grant->organisationId, $reason)) {
                throw new RuntimeException('The grant is no longer available for replacement.');
            }

            $replacement = $this->write($database, $grant, $isProvisioning);

            return $replacement ?? throw new RuntimeException('The replacement grant revision was retired.');
        });
    }

    /**
     * Run trusted reconciliation under the same lock and registry revision as
     * the grant writer. Use this connection for transactionally coupled work.
     * The grant methods still run their own management authorization.
     *
     * @template Value
     *
     * @param  callable(Connection): Value  $write
     * @return Value
     */
    public function withinTransaction(callable $write): mixed
    {
        $database = $this->database->connection();
        SuperAdminMutex::assertCommittedIsolation($database);

        return $database->transaction(function () use ($database, $write): mixed {
            // Share the existing lock with privileged group and role writes.
            SuperAdminMutex::acquire($database);

            if (! $database->table('resource_grant_registry')->where('id', 1)->where('revision', $this->registry->revision)->exists()) {
                throw new RuntimeException('This writer does not have the active resource registry revision.');
            }

            return $write($database);
        });
    }

    private function write(Connection $database, ResourceGrantData $grant, bool $isProvisioning): ?string
    {
        $createdBy = $this->delegation->authorize($grant->organisationId, 'create', $isProvisioning);
        $resource = $this->registry->find($grant->resourceType);
        $subjectKey = $this->validate($database, $grant, $resource === null);

        if (! $isProvisioning) {
            $this->delegation->assertGrant($database, $grant, $createdBy);
            $this->governance->assertDelegable($grant);
        }

        $slot = $this->sourceSlot($database, $grant);

        if ($slot !== null && (clone $slot)->where('highest_applied_revision', '>=', $grant->sourceRevision)->exists()) {
            $record = $database->table('resource_grants')->where('source', $grant->source)
                ->where('source_public_id', $grant->sourcePublicId)->where('source_slot', $grant->sourceSlot)
                ->where('source_revision', $grant->sourceRevision)->whereNull('revoked_at')->value('public_id');

            return is_string($record) ? $record : null;
        }

        if ($slot !== null && $database->table('resource_grants')->where('source', $grant->source)
            ->where('source_public_id', $grant->sourcePublicId)->where('source_slot', $grant->sourceSlot)->whereNull('revoked_at')->exists()) {
            throw new InvalidArgumentException('A source update must replace the current revision.');
        }

        $this->validateCeilingProfile($database, $grant);
        $encoded = $this->terms->encode($resource, $grant->constraints);
        $publicId = (string) Str::uuid7();
        $instant = now('UTC')->format('Y-m-d H:i:s');
        $row = [
            'public_id' => $publicId,
            'organisation_id' => $grant->organisationId,
            'subject_kind' => $grant->subjectKind->value,
            $grant->subjectKind->column() => $subjectKey,
            'resource_type' => $grant->resourceType,
            'scope_kind' => $grant->scope->kind,
            'scope_public_id' => $grant->scope->publicId,
            'action_kind' => $grant->bundleVersion === null ? 'single' : 'bundle',
            'action_key' => $grant->actionKey,
            'action_version' => $grant->bundleVersion ?? 1,
            'effect' => $grant->effect->value,
            'schema_version' => 1,
            'constraints' => $encoded['canonical'],
            'term_count' => count($encoded['terms']),
            'predicate_digest' => ResourceGrantTermsService::digest($encoded['canonical']),
            'starts_at' => self::instant($grant->startsAt),
            'expires_at' => self::instant($grant->expiresAt),
            'source' => $grant->source,
            'source_public_id' => $grant->sourcePublicId,
            'source_slot' => $grant->sourceSlot,
            'source_revision' => $grant->sourceRevision,
            'created_by' => $createdBy,
            'metadata' => $grant->metadata === [] ? null : json_encode($grant->metadata, JSON_THROW_ON_ERROR),
            'created_at' => $instant,
            'updated_at' => $instant,
        ];
        $grantId = $database->table('resource_grants')->insertGetId($row);
        $database->table('resource_grant_terms')->insert(array_map(
            static fn (array $term): array => ['grant_id' => $grantId, ...$term],
            $encoded['terms'],
        ));

        if ($slot !== null) {
            $slot->update(['highest_applied_revision' => $grant->sourceRevision]);
        }

        ResourceEpochService::advance($database, $grant->organisationId, $grant->subjectKind->value, $subjectKey);
        $this->governance->record($database, 'create', null, ResourceGrantSnapshotService::governance($database, [...$row, 'is_provisioning' => $isProvisioning]));
        $database->afterCommit(fn () => $this->events->dispatch(new ResourceGrantCreatedEvent($publicId, $grant->organisationId, $grant->resourceType, $grant->actionKey)));

        return $publicId;
    }

    private function revokeGrant(Connection $database, string $publicId, ?string $organisationId, string $reason): bool
    {
        ResourceRegistryService::assertName($reason);
        $revokedBy = $this->governance->authorize($organisationId, 'revoke');
        $query = $database->table('resource_grants')->where('public_id', $publicId)->where('organisation_id', $organisationId)->whereNull('revoked_at');
        $current = $query->lockForUpdate()->first();

        if ($current === null) {
            return false;
        }

        $resourceType = $current->resource_type;
        $action = $current->action_key;
        $subjectKind = $current->subject_kind;

        if (! is_string($resourceType) || ! is_string($action) || ! is_string($subjectKind)) {
            throw new RuntimeException('Invalid stored resource grant.');
        }

        $kind = GrantSubjectEnum::from($subjectKind);
        $subject = $current->{$kind->column()};

        if (! is_int($subject) && ! is_string($subject)) {
            throw new RuntimeException('Invalid stored resource grant subject.');
        }

        $instant = now('UTC')->format('Y-m-d H:i:s');
        $changes = ['revoked_at' => $instant, 'revoked_by' => $revokedBy, 'revocation_reason' => $reason, 'updated_at' => $instant];
        $query->update($changes);
        ResourceEpochService::advance($database, $organisationId, $kind->value, $subject);
        $this->governance->record($database, 'revoke', ResourceGrantSnapshotService::governance($database, (array) $current),
            ResourceGrantSnapshotService::governance($database, [...(array) $current, ...$changes]));
        $database->afterCommit(fn () => $this->events->dispatch(new ResourceGrantRevokedEvent($publicId, $organisationId, $resourceType, $action, $reason)));

        return true;
    }

    private function sourceSlot(Connection $database, ResourceGrantData $grant): ?Builder
    {
        if ($grant->source === 'manual') {
            return null;
        }

        $key = ['source' => $grant->source, 'source_public_id' => $grant->sourcePublicId, 'source_slot' => $grant->sourceSlot];
        $slots = $database->table('resource_grant_source_slots');
        $slots->insertOrIgnore([...$key, 'highest_applied_revision' => 0]);

        return $slots->where($key);
    }

    private function validate(Connection $database, ResourceGrantData $grant, bool $isReserved): int|string
    {
        if ($grant->effect !== GrantEffectEnum::Allow
            || ($grant->startsAt !== null && $grant->expiresAt !== null && $grant->startsAt >= $grant->expiresAt)
            || ($grant->organisationId !== null && ! self::isUuid($grant->organisationId))) {
            throw new InvalidArgumentException('Invalid grant boundary, window or effect.');
        }

        $this->validateSource($grant);
        [$subjectKey, $principalType] = $this->validateSubject($database, $grant);

        if ($isReserved) {
            if ($grant->resourceType !== ResourceRegistryService::OWNER_EQUIVALENT || $grant->actionKey !== ResourceRegistryService::FOLLOW_OWNER
                || $grant->bundleVersion !== null || $grant->scope->kind !== 'boundary' || $grant->constraints !== [] || $principalType !== 'ceiling') {
                throw new InvalidArgumentException('Invalid reserved owner-equivalent grant.');
            }

            return $subjectKey;
        }

        $resource = $this->registry->find($grant->resourceType);

        if ($resource === null || ($resource->organisationColumn === null) !== ($grant->organisationId === null)
            || ($grant->scope->kind !== 'boundary' && ! isset($resource->scopes[$grant->scope->kind]))
            || ($grant->bundleVersion === null && ! in_array($grant->actionKey, $resource->actions, true))
            || ($grant->bundleVersion !== null && ! isset($resource->bundles[$grant->actionKey.'@'.$grant->bundleVersion]))) {
            throw new InvalidArgumentException('Invalid registered grant action, boundary or scope.');
        }

        if (str_contains(json_encode($grant->constraints, JSON_THROW_ON_ERROR), '"access.role-binding"')
            && ($principalType !== 'ceiling' || ! array_key_exists('access.role-binding', $grant->constraints))) {
            throw new InvalidArgumentException('Role binding is valid only on a ceiling grant.');
        }

        $this->validateScope($database, $resource, $grant);

        return $subjectKey;
    }

    private function validateScope(Connection $database, ResourceTypeData $resource, ResourceGrantData $grant): void
    {
        $definition = $resource->scopes[$grant->scope->kind] ?? null;

        if ($definition === null) {
            return;
        }

        $isRelation = $definition instanceof ResourceRelationData;
        $reference = $isRelation
            ? $database->table($definition->table)->where($definition->scopeColumn, $grant->scope->publicId)
            : $database->table($resource->table)->where($definition, $grant->scope->publicId);
        $boundary = $isRelation ? $definition->organisationColumn : $resource->organisationColumn;

        if ($boundary !== null) {
            $reference->where($boundary, $grant->organisationId);
        }

        if (! $reference->exists()) {
            throw new InvalidArgumentException('Grant scope does not exist in this boundary.');
        }
    }

    private function validateSource(ResourceGrantData $grant): void
    {
        if ($grant->source === 'manual') {
            if ($grant->sourcePublicId !== null || $grant->sourceSlot !== null || $grant->sourceRevision !== null) {
                throw new InvalidArgumentException('A manual grant cannot carry source revision fields.');
            }

            return;
        }

        if (! isset($this->registry->sources[$grant->source]) || ! self::isUuid($grant->sourcePublicId) || $grant->sourceSlot === null
            || $grant->sourceSlot < 0 || $grant->sourceSlot > 65535 || $grant->sourceRevision === null || $grant->sourceRevision < 1) {
            throw new InvalidArgumentException('Invalid grant provenance.');
        }
    }

    private function validateCeilingProfile(Connection $database, ResourceGrantData $grant): void
    {
        if ($grant->subjectKind !== GrantSubjectEnum::Principal) {
            return;
        }

        $principal = $database->table('principals')->where('id', $grant->subject)->first(['type', 'owner_principal_id']);

        if ($principal === null || $principal->type !== 'ceiling') {
            return;
        }

        $isOwnerEquivalent = $grant->resourceType === ResourceRegistryService::OWNER_EQUIVALENT;
        $instant = now('UTC')->format('Y-m-d H:i:s');
        $other = $database->table('resource_grants')->where('principal_id', $grant->subject)->whereNull('revoked_at')
            ->where(function (Builder $window) use ($instant): void {
                $window->whereNull('expires_at')->orWhere('expires_at', '>', $instant);
            });

        if ($isOwnerEquivalent) {
            if ($other->exists() || $principal->owner_principal_id === null || ! $database->table('principals')
                ->where('id', $principal->owner_principal_id)->where('type', 'user')->whereNotNull('user_id')
                ->where('organisation_id', $grant->organisationId)->whereNull('deactivated_at')->exists()) {
                throw new InvalidArgumentException('An owner-equivalent profile requires one arm and a verified human owner.');
            }
        } elseif ($other->where('resource_type', ResourceRegistryService::OWNER_EQUIVALENT)->exists()) {
            throw new InvalidArgumentException('An enumerated profile cannot also follow its owner.');
        }
    }

    /** @return array{int|string, ?string} */
    private function validateSubject(Connection $database, ResourceGrantData $grant): array
    {
        return match ($grant->subjectKind) {
            GrantSubjectEnum::Principal => [$grant->subject, $this->principalType($database, $grant)],
            GrantSubjectEnum::Group, GrantSubjectEnum::Role => [$this->resolveRoleOrGroup($database, $grant), null],
            GrantSubjectEnum::Audience => in_array($grant->subject, $this->registry->audiences, true)
                ? [$grant->subject, null] : throw new InvalidArgumentException('Invalid grant audience.'),
        };
    }

    private function resolveRoleOrGroup(Connection $database, ResourceGrantData $grant): int|string
    {
        $table = ResourceGrantSnapshotService::subjectTable($grant->subjectKind);
        $kind = $grant->subjectKind->value;

        if ($table === null || ! self::isUuid($grant->subject)) {
            throw new InvalidArgumentException("Invalid grant {$kind}.");
        }

        $subjects = $database->table($table)->where('public_id', $grant->subject);

        if ($grant->subjectKind === GrantSubjectEnum::Group) {
            $subjects->where('organisation_id', $grant->organisationId)->whereNull('deleted_at');
        } elseif (config('permission.teams') === true) {
            $team = config()->string('permission.column_names.team_foreign_key', 'team_id');
            $subjects->where(function (Builder $scoped) use ($team, $grant): void {
                $scoped->whereNull($team)->orWhere($team, $grant->organisationId);
            });
        }

        $key = $subjects->value('id');

        return is_int($key) || is_string($key) ? $key : throw new InvalidArgumentException("Invalid grant {$kind}.");
    }

    private function principalType(Connection $database, ResourceGrantData $grant): string
    {
        $type = self::isUuid($grant->subject)
            ? $database->table('principals')->where('id', $grant->subject)->where('organisation_id', $grant->organisationId)->whereNull('deactivated_at')->value('type')
            : null;

        return is_string($type) ? $type : throw new InvalidArgumentException('Invalid grant principal.');
    }

    private static function isUuid(?string $value): bool
    {
        return $value !== null && Str::isUuid($value) && strtolower($value) === $value;
    }

    private static function instant(?DateTimeImmutable $value): ?string
    {
        return $value?->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }
}
