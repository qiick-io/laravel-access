<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use LogicException;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Data\ResourceGrantInventoryData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\GrantSubjectEnum;
use stdClass;
use UnexpectedValueException;

/** Reads the package's retained grant history for trusted reconciliation and audit code.
 *
 * @api
 */
final readonly class ResourceGrantInventoryService
{
    public const string INSTANCE_BOUNDARY = 'instance';

    /**
     * @internal Resolve the service from the container.
     *
     * @param  (Closure(): array{ResourceRegistryService, PerimeterSubjectsService})|null  $perimeter  Resolve the perimeter only for live actor reads.
     */
    public function __construct(private DatabaseManager $database, private ?Closure $perimeter = null) {}

    /** Look up a retained grant by its public UUID in one exact boundary. */
    public function find(string $publicId, string $organisationId): ?ResourceGrantInventoryData
    {
        $grant = $this->grants($organisationId)->where('resource_grants.public_id', $publicId)->first();

        return $grant === null ? null : self::snapshot($grant);
    }

    /**
     * Read retained grants for one source in issuance order within one exact boundary.
     * A null source ID filter includes all objects for the named source.
     *
     * @param  list<string>|null  $sourcePublicIds
     * @return Collection<int, ResourceGrantInventoryData>
     */
    public function forSource(string $organisationId, string $source, ?array $sourcePublicIds = null): Collection
    {
        $grants = $this->grants($organisationId)->where('resource_grants.source', $source);

        if ($sourcePublicIds !== null) {
            $grants->whereIn('resource_grants.source_public_id', $sourcePublicIds);
        }

        return $grants->get()->map(self::snapshot(...));
    }

    /**
     * Read retained grants for the named subjects in one exact boundary, in issuance order.
     *
     * @param  list<string>  $subjects
     * @return Collection<int, ResourceGrantInventoryData>
     */
    public function forSubjects(string $organisationId, GrantSubjectEnum $subjectKind, array $subjects): Collection
    {
        if ($subjectKind !== GrantSubjectEnum::Audience) {
            $subjects = array_filter($subjects, static fn (string $subject): bool => Str::isUuid($subject) && strtolower($subject) === $subject);
        }

        $column = match ($subjectKind) {
            GrantSubjectEnum::Principal => 'resource_grants.principal_id',
            GrantSubjectEnum::Group => 'grant_group.public_id',
            GrantSubjectEnum::Role => 'grant_role.public_id',
            GrantSubjectEnum::Audience => 'resource_grants.audience',
        };

        return $this->grants($organisationId)->where('resource_grants.subject_kind', $subjectKind->value)
            ->whereIn($column, $subjects)->get()->map(self::snapshot(...));
    }

    /**
     * List live actor-side grant rows for display at one instant and in one boundary.
     * Subject IDs are public IDs. Use perimeter evaluation to authorize a record or
     * intersect the actor's grants with owner or credential ceilings.
     *
     * @return Collection<int, ResourceGrantInventoryData>
     */
    public function forEffectiveActor(PerimeterActorData $actor, string $resourceType, DateTimeImmutable $at): Collection
    {
        if (! Str::isUuid($actor->principalId) || ($actor->ceilingPrincipalId !== null && ! Str::isUuid($actor->ceilingPrincipalId))
            || ($actor->ceilingPrincipalId !== null) !== $actor->isCredential) {
            return new Collection;
        }

        [$registry, $subjects] = $this->perimeter?->__invoke() ?? throw new LogicException('Resolve live grant inventory from the container.');

        if ($registry->find($resourceType) === null) {
            return new Collection;
        }

        /** @var Connection $connection */
        $connection = $this->database->connection();
        $instant = $at->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
        $chain = $subjects->chain($connection, $actor->principalId, $actor->organisationId, $instant);

        if ($chain === [] || in_array('ceiling', array_column($chain, 'type'), true)) {
            return new Collection;
        }

        $subject = $chain[0];
        $root = $chain[array_key_last($chain)];
        $requiresOwner = $actor->isDelegated || $subject['owner'] !== null || in_array($subject['type'], $registry->ownerRequiredTypes, true);

        if ($requiresOwner && $root['type'] !== 'user') {
            return new Collection;
        }

        $grants = $this->grants($actor->organisationId)
            ->where('resource_grants.resource_type', $resourceType)
            ->where('resource_grants.schema_version', 1)
            ->where('resource_grants.effect', GrantEffectEnum::Allow->value)
            ->whereNull('resource_grants.revoked_at')
            ->where(fn (Builder $window): Builder => $window->whereNull('resource_grants.starts_at')->orWhere('resource_grants.starts_at', '<=', $instant))
            ->where(fn (Builder $window): Builder => $window->whereNull('resource_grants.expires_at')->orWhere('resource_grants.expires_at', '>', $instant));

        foreach ($chain as $link) {
            $grants->whereExists($subjects->active($connection, $link['id'], $actor->organisationId, $instant)
                ->where('owner_principal_id', $link['owner'])->where('type', $link['type'])->where('user_id', $link['user']));
        }

        $subjects->apply($grants, $actor, $subject['id'], $subject['user'], $instant, 'resource_grants');
        $subjects->provenance($grants, $subject['id'], $actor->organisationId, 'resource_grants');

        return $grants->get()->map(self::snapshot(...));
    }

    /**
     * Instance-scoped maintenance data. Source UUIDs and slots are global within one source name.
     * Returns only slot identities and high-water marks, which survive pruning.
     *
     * @return array<string, array<int, int>> Highest applied revisions indexed by source UUID and slot.
     */
    public function sourceSlots(string $source, ?string $sourcePublicId = null): array
    {
        $slots = $this->database->connection()->table('resource_grant_source_slots')->useWritePdo()->where('source', $source);

        if ($sourcePublicId !== null) {
            $slots->where('source_public_id', $sourcePublicId);
        }

        $revisions = [];

        foreach ($slots->get(['source_public_id', 'source_slot', 'highest_applied_revision']) as $slot) {
            /** @var object{source_public_id: string, source_slot: int, highest_applied_revision: int} $slot */
            // PHP normalizes integer array keys even when PDO returns the slot as a string.
            $revisions[$slot->source_public_id][$slot->source_slot] = (int) $slot->highest_applied_revision;
        }

        return $revisions;
    }

    private function grants(?string $organisationId): Builder
    {
        $roles = config()->string('permission.table_names.roles', 'roles');

        return $this->database->connection()->table('resource_grants')->useWritePdo()
            ->leftJoin('user_groups as grant_group', 'grant_group.id', '=', 'resource_grants.user_group_id')
            ->leftJoin($roles.' as grant_role', 'grant_role.id', '=', 'resource_grants.role_id')
            ->select('resource_grants.*', 'grant_group.public_id as group_public_id', 'grant_role.public_id as role_public_id')
            ->where('resource_grants.organisation_id', $organisationId === self::INSTANCE_BOUNDARY ? null : $organisationId)
            ->orderBy('resource_grants.id');
    }

    /** @param stdClass $row A grant maintained by the package writer and schema constraints. */
    private static function snapshot(stdClass $row): ResourceGrantInventoryData
    {
        /** @var stdClass&object{public_id: string, subject_kind: string, principal_id: string|null, group_public_id: string|null, role_public_id: string|null, audience: string|null, organisation_id: string|null, resource_type: string, scope_kind: string, scope_public_id: string|null, action_key: string, action_kind: string, action_version: int, effect: string, constraints: string, starts_at: string|null, expires_at: string|null, source: string, source_public_id: string|null, source_slot: int|null, source_revision: int|null, metadata: string|null, revoked_at: string|null, revocation_reason: string|null} $row */
        $kind = GrantSubjectEnum::from($row->subject_kind);
        $subject = match ($kind) {
            GrantSubjectEnum::Principal => $row->principal_id,
            GrantSubjectEnum::Group => $row->group_public_id,
            GrantSubjectEnum::Role => $row->role_public_id,
            GrantSubjectEnum::Audience => $row->audience,
        } ?? throw new UnexpectedValueException('The retained resource grant has no subject.');
        /** @var array<string, mixed> $constraints */
        $constraints = json_decode($row->constraints, true, flags: JSON_THROW_ON_ERROR);
        /** @var array<string, scalar|null> $metadata */
        $metadata = $row->metadata === null ? [] : json_decode($row->metadata, true, flags: JSON_THROW_ON_ERROR);

        return new ResourceGrantInventoryData($row->public_id, new ResourceGrantData(
            $kind, $subject, $row->organisation_id, $row->resource_type, new ResourceScopeData($row->scope_kind, $row->scope_public_id),
            $row->action_key, GrantEffectEnum::from($row->effect), $constraints,
            bundleVersion: $row->action_kind === 'bundle' ? (int) $row->action_version : null,
            startsAt: self::instant($row->starts_at), expiresAt: self::instant($row->expires_at),
            source: $row->source, sourcePublicId: $row->source_public_id,
            sourceSlot: $row->source_slot === null ? null : (int) $row->source_slot,
            sourceRevision: $row->source_revision === null ? null : (int) $row->source_revision, metadata: $metadata,
        ), self::instant($row->revoked_at), $row->revocation_reason);
    }

    private static function instant(?string $value): ?DateTimeImmutable
    {
        return $value === null ? null : new DateTimeImmutable($value, new DateTimeZone('UTC'));
    }
}
