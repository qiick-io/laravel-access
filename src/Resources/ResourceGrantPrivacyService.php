<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Qiick\Access\Contracts\ResourceGrantGovernanceContract;
use Qiick\Access\Principals\EloquentPrincipalDirectory;

/** Reads and erases the same grant relationships, exclusively by stored subject links.
 *
 * @internal
 */
final readonly class ResourceGrantPrivacyService
{
    public function __construct(private EloquentPrincipalDirectory $principals) {}

    /**
     * The eraser holds the lifecycle mutex for writes to both grants and principals.
     *
     * @return array{deleted: int, anonymised: int, terms: int}
     */
    public function erase(Connection $connection, int|string $userId, ?string $organisationId, bool $isDryRun): array
    {
        [$owned, $attributed] = $this->queries($connection, $userId, $organisationId);
        $counts = ['deleted' => $owned->count(), 'anonymised' => $attributed->count(),
            'terms' => $connection->table('resource_grant_terms')->whereIn('grant_id', (clone $owned)->select('id'))->count()];

        if ($isDryRun) {
            return $counts;
        }

        $governance = app(ResourceGrantGovernanceContract::class);
        $owned->orderBy('id')->lockForUpdate()->chunkById(100, static function ($grants) use ($connection, $governance): void {
            foreach ($grants as $grant) {
                /** @var object{public_id: string, organisation_id: ?string, source: string, source_public_id: ?string, source_slot: ?int, id: int, principal_id: string} $grant */
                // A mirror can retire the affected policy by public reference.
                // Erasure audit never serializes the former predicate or subject.
                $governance->record($connection, 'erase', [
                    'public_id' => $grant->public_id,
                    'organisation_id' => $grant->organisation_id,
                    'source' => $grant->source,
                    'source_public_id' => $grant->source_public_id,
                    'source_slot' => $grant->source_slot,
                ], null);
                $connection->table('resource_grants')->where('id', $grant->id)->delete();
                ResourceEpochService::advance($connection, $grant->organisation_id, 'principal', $grant->principal_id);
            }
        });
        $attributed->where('created_by', $userId)->update(['created_by' => null]);
        [, $revoked] = $this->queries($connection, $userId, $organisationId);
        $revoked->where('revoked_by', $userId)->update(['revoked_by' => null]);

        return $counts;
    }

    /** @return list<array<string, scalar|null>> */
    public function export(Connection $connection, int|string $userId, ?string $organisationId): array
    {
        [$owned, $attributed] = $this->queries($connection, $userId, $organisationId);
        $rows = [];

        foreach ($owned->orderBy('public_id')->get(['public_id', 'organisation_id', 'resource_type', 'action_kind', 'action_key',
            'action_version', 'scope_kind', 'scope_public_id', 'effect', 'schema_version', 'constraints',
            'metadata', 'source', 'source_public_id', 'source_slot', 'source_revision', 'starts_at',
            'expires_at', 'created_at', 'updated_at', 'revoked_at', 'revocation_reason']) as $row) {
            $rows[] = ['relation' => 'subject', ...$this->scalars($row)];
        }

        foreach ($attributed->orderBy('public_id')->get(['public_id', 'created_by', 'revoked_by', 'created_at', 'revoked_at']) as $row) {
            if ((is_string($row->created_by) || is_int($row->created_by)) && (string) $row->created_by === (string) $userId) {
                $rows[] = ['relation' => 'created', ...$this->scalars((object) ['public_id' => $row->public_id, 'created_at' => $row->created_at])];
            }

            if ((is_string($row->revoked_by) || is_int($row->revoked_by)) && (string) $row->revoked_by === (string) $userId) {
                $rows[] = ['relation' => 'revoked', ...$this->scalars((object) ['public_id' => $row->public_id, 'revoked_at' => $row->revoked_at])];
            }
        }

        return $rows;
    }

    /** @return array{Builder, Builder} */
    private function queries(Connection $connection, int|string $userId, ?string $organisationId): array
    {
        $ownedIds = $this->principals->resourceGrantSubjectIds($userId, $organisationId);
        $grants = $connection->table('resource_grants')->useWritePdo();

        if ($organisationId !== null) {
            $grants->where('organisation_id', $organisationId);
        }

        return [
            (clone $grants)->whereIn('principal_id', $ownedIds),
            $grants->where(function (Builder $unrelated) use ($ownedIds): void {
                $unrelated->whereNull('principal_id')->orWhereNotIn('principal_id', $ownedIds);
            })->where(function (Builder $references) use ($userId): void {
                $references->where('created_by', $userId)->orWhere('revoked_by', $userId);
            }),
        ];
    }

    /** @return array<string, scalar|null> */
    private function scalars(object $row): array
    {
        $result = [];

        foreach (get_object_vars($row) as $column => $value) {
            if (is_string($column) && ($value === null || is_scalar($value))) {
                $result[$column] = is_string($value) && str_ends_with($column, '_at')
                    ? Carbon::parse($value, 'UTC')->toIso8601ZuluString() : $value;
            }
        }

        return $result;
    }
}
