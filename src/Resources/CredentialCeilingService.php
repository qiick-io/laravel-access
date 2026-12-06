<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use InvalidArgumentException;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Data\ResourceGrantInventoryData;
use Qiick\Access\Enums\GrantSubjectEnum;
use RuntimeException;

/** Inspects and moves credential ceiling arms without exposing materialized terms to callers.
 *
 * @api
 */
final readonly class CredentialCeilingService
{
    /** @internal Resolve the service from the container. */
    public function __construct(
        private DatabaseManager $database,
        private ResourceGrantInventoryService $inventory,
        private ResourceRegistryService $registry,
        private ResourceGrantTermsService $terms,
        private WriteResourceGrantAction $writer,
    ) {}

    /**
     * Verify the retained, unrevoked arms of a ceiling that has not been deactivated.
     * Scheduled and expired arms are included with their original time windows.
     * A preview reads from the primary connection without taking the writer lock.
     *
     * @return list<ResourceGrantInventoryData>
     *
     * @throws InvalidArgumentException If a predicate cannot be encoded with the active registry.
     * @throws RuntimeException If the ceiling or its stored predicates cannot be verified.
     */
    public function inspect(string $ceilingId, ?string $organisationId): array
    {
        $database = $this->database->connection();
        $this->assertCeiling($database, $ceilingId, $organisationId);

        return $this->verifiedArms($database, $ceilingId, $organisationId);
    }

    /**
     * Move every enumerated arm to a ceiling with no unrevoked arms in the same boundary. Each
     * replacement runs the audited writer and advances its existing source slot.
     * The product owns the credential compare-and-swap and principal lifecycle.
     *
     * @return list<string> Replacement grant UUIDs in the original issuance order.
     *
     * @throws InvalidArgumentException If a predicate or its replacement fails grant validation.
     * @throws RuntimeException If either ceiling or any arm cannot be moved safely.
     */
    public function rebind(
        string $previousCeilingId,
        string $replacementCeilingId,
        ?string $organisationId,
        string $reason,
        bool $isProvisioning = false,
    ): array {
        return $this->writer->withinTransaction(function (Connection $database) use ($previousCeilingId, $replacementCeilingId, $organisationId, $reason, $isProvisioning): array {
            $this->assertCeiling($database, $previousCeilingId, $organisationId);
            $this->assertCeiling($database, $replacementCeilingId, $organisationId);

            if ($previousCeilingId === $replacementCeilingId || $this->unrevokedArms($replacementCeilingId, $organisationId)->isNotEmpty()) {
                throw new RuntimeException('The replacement credential ceiling must be distinct and empty.');
            }

            $arms = $this->verifiedArms($database, $previousCeilingId, $organisationId);
            $replacements = [];

            foreach ($arms as $arm) {
                $grant = $arm->grant;

                if ($grant->resourceType === ResourceRegistryService::OWNER_EQUIVALENT) {
                    throw new RuntimeException('An owner-equivalent credential ceiling requires separate provisioning.');
                }

                $replacements[] = $this->writer->replace($arm->publicId, new ResourceGrantData(
                    $grant->subjectKind, $replacementCeilingId, $organisationId, $grant->resourceType, $grant->scope,
                    $grant->actionKey, $grant->effect, $grant->constraints, $grant->bundleVersion, $grant->startsAt, $grant->expiresAt,
                    $grant->source, $grant->sourcePublicId, $grant->sourceSlot,
                    $grant->sourceRevision === null ? null : $grant->sourceRevision + 1, $grant->metadata,
                ), $reason, $isProvisioning);
            }

            return $replacements;
        });
    }

    private function assertCeiling(Connection $database, string $ceilingId, ?string $organisationId): void
    {
        if (! $database->table('principals')->useWritePdo()->where('id', $ceilingId)->where('organisation_id', $organisationId)
            ->where('type', 'ceiling')->whereNull('deactivated_at')->exists()) {
            throw new RuntimeException('The credential ceiling is unavailable in this boundary.');
        }
    }

    /** @return list<ResourceGrantInventoryData> */
    private function verifiedArms(Connection $database, string $ceilingId, ?string $organisationId): array
    {
        $arms = array_values($this->unrevokedArms($ceilingId, $organisationId)->all());

        foreach ($arms as $arm) {
            $grant = $arm->grant;
            $encoded = $this->terms->encode($this->registry->find($grant->resourceType), $grant->constraints);
            $storedGrantId = $database->table('resource_grants')->useWritePdo()->where('public_id', $arm->publicId)
                ->where('schema_version', 1)->where('term_count', count($encoded['terms']))
                ->where('predicate_digest', ResourceGrantTermsService::digest($encoded['canonical']))->value('id');

            if ($storedGrantId === null) {
                throw new RuntimeException('The credential ceiling predicate no longer matches its grant.');
            }

            $terms = $database->table('resource_grant_terms')->useWritePdo()->where('grant_id', $storedGrantId);
            $this->assertTerms($terms, $encoded['terms']);
        }

        return $arms;
    }

    /** @return Collection<int, ResourceGrantInventoryData> */
    private function unrevokedArms(string $ceilingId, ?string $organisationId): Collection
    {
        return $this->inventory->forSubjects($organisationId ?? ResourceGrantInventoryService::INSTANCE_BOUNDARY, GrantSubjectEnum::Principal, [$ceilingId])
            ->whereNull('revokedAt');
    }

    /** @param list<array<string, scalar|null>> $expected */
    private function assertTerms(Builder $terms, array $expected): void
    {
        if ($terms->count() !== count($expected)) {
            throw new RuntimeException('The credential ceiling terms no longer match their grant.');
        }

        // Compare via the column types so fixed-scale decimals and boolean representations
        // match on every supported engine. Batches stay below SQLite's parameter limit.
        foreach (array_chunk($expected, 32) as $batch) {
            $matching = (clone $terms)->where(static function (Builder $alternatives) use ($batch): void {
                foreach ($batch as $term) {
                    $alternatives->orWhere(static function (Builder $matchingTerm) use ($term): void {
                        if ($term['value_decimal'] !== null) {
                            // An explicit numeric cast avoids rounding to a floating-point comparison on MySQL.
                            $matchingTerm->whereRaw('value_decimal = CAST(? AS DECIMAL(24,8))', [$term['value_decimal']]);
                            unset($term['value_decimal']);
                        }

                        $matchingTerm->where($term);
                    });
                }
            });

            if ($matching->count() !== count($batch)) {
                throw new RuntimeException('The credential ceiling terms no longer match their grant.');
            }
        }
    }
}
