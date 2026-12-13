<?php

declare(strict_types=1);

namespace Qiick\Access\Resources;

use InvalidArgumentException;
use Qiick\Access\Data\ResourceRelationData;
use Qiick\Access\Data\ResourceSourceData;
use Qiick\Access\Data\ResourceTypeData;

/** Closed registration of trusted SQL facts and policy vocabulary for one application.
 *
 * @api
 */
final class ResourceRegistryService
{
    public const string OWNER_EQUIVALENT = 'access.owner-equivalent';

    public const string FOLLOW_OWNER = 'access.follow-owner';

    /** @var array<string, ResourceTypeData> */
    private array $resources = [];

    /**
     * @param  list<ResourceTypeData>  $resources
     * @param  array<string, ResourceSourceData>  $sources
     * @param  list<string>  $audiences
     * @param  list<string>  $ownerRequiredTypes
     */
    public function __construct(
        array $resources,
        public readonly array $sources = [],
        public readonly array $audiences = [],
        public readonly array $ownerRequiredTypes = ['agent', 'service'],
        public readonly int $revision = 1,
    ) {
        if ($revision < 1) {
            throw new InvalidArgumentException('A resource registry needs a positive revision.');
        }

        foreach ($resources as $resource) {
            $this->register($resource);
        }

        foreach ($sources as $name => $source) {
            self::assertName($name);

            if ($name === 'manual') {
                throw new InvalidArgumentException('Manual grant provenance is reserved.');
            }

            self::assertIdentifiers([$source->table, $source->publicIdColumn, $source->slotColumn, $source->revisionColumn, $source->organisationColumn, $source->principalColumn]);
        }

        foreach ([...$audiences, ...$ownerRequiredTypes] as $entry) {
            self::assertName($entry);
        }
    }

    public function find(string $name): ?ResourceTypeData
    {
        return $this->resources[$name] ?? null;
    }

    /** @return list<ResourceTypeData> */
    public function types(): array
    {
        return array_values($this->resources);
    }

    /** @internal */
    public static function assertName(string $name): void
    {
        if (preg_match('/\A[a-z][a-z0-9._-]{0,95}\z/', $name) !== 1) {
            throw new InvalidArgumentException('Invalid registered resource name.');
        }
    }

    /** @param list<string|null> $identifiers */
    private static function assertIdentifiers(array $identifiers): void
    {
        foreach ($identifiers as $identifier) {
            if ($identifier !== null && preg_match('/\A[a-zA-Z_][a-zA-Z0-9_]{0,62}\z/', $identifier) !== 1) {
                throw new InvalidArgumentException('Invalid resource SQL identifier.');
            }
        }
    }

    private function register(ResourceTypeData $resource): void
    {
        self::assertName($resource->name);
        self::assertIdentifiers([$resource->table, $resource->recordColumn, $resource->organisationColumn, $resource->fieldColumn, $resource->pageIndexName]);

        foreach ($resource->candidateTables as $candidate => $table) {
            self::assertName($candidate);
            self::assertIdentifiers([$table]);
        }

        if (isset($this->resources[$resource->name]) || $resource->name === self::OWNER_EQUIVALENT || $resource->actions === []) {
            throw new InvalidArgumentException('Duplicate, reserved, or actionless resource type.');
        }

        foreach ($resource->actions as $action) {
            self::assertName($action);
        }

        foreach ($resource->bundles as $reference => $actions) {
            if (preg_match('/\A[a-z][a-z0-9._-]{0,95}@[1-9][0-9]{0,3}\z/', $reference) !== 1 || $actions === [] || array_diff($actions, $resource->actions) !== []) {
                throw new InvalidArgumentException('Invalid resource action bundle.');
            }
        }

        foreach ($resource->scopes as $name => $scope) {
            self::assertName($name);

            if ($name === 'boundary') {
                throw new InvalidArgumentException('Boundary scope is reserved.');
            }

            if ($scope instanceof ResourceRelationData) {
                $this->assertRelation($scope, $resource);
            } else {
                self::assertIdentifiers([$scope]);
            }
        }

        foreach ($resource->attributes as $name => $attribute) {
            self::assertName($name);
            self::assertIdentifiers([$attribute->column, $attribute->pageIndexName]);

            if (array_key_exists($name, $resource->scopes)
                || in_array($name, ['access.true', 'access.role-binding', 'access.any-of'], true)
                || ! in_array($attribute->operandType, ['text', 'uuid', 'integer', 'decimal', 'boolean', 'datetime'], true)
                || $attribute->version < 1 || $attribute->version > 65535
                || ($attribute->compiler === null && array_diff($attribute->operators, ['equals', 'not_equals', 'prefix', 'not_prefix', 'at_most', 'at_least', 'empty', 'not_empty', 'less_than', 'at_or_below', 'greater_than', 'at_or_above', 'contains']) !== [])) {
                throw new InvalidArgumentException('Invalid registered resource constraint.');
            }

            foreach ($attribute->operators as $operator) {
                if (preg_match('/\A[a-z][a-z0-9_]{0,23}\z/', $operator) !== 1 || str_starts_with($operator, 'constant_')) {
                    throw new InvalidArgumentException('Invalid registered resource operator.');
                }
            }

            if (($attribute->operandType !== 'text' && array_intersect(['prefix', 'not_prefix', 'contains', 'at_most', 'at_least'], $attribute->operators) !== [])
                || (array_intersect(['at_most', 'at_least'], $attribute->operators) !== [] && ($attribute->order === [] || count(array_unique($attribute->order)) !== count($attribute->order)))) {
                throw new InvalidArgumentException('Resource operator does not match its registered operand.');
            }

            if ($attribute->relation !== null) {
                $this->assertRelation($attribute->relation, $resource);
            }

            if ($attribute->pageIndexName !== null && ($attribute->relation !== null || $attribute->compiler !== null
                || array_intersect(['equals', 'at_most', 'at_least'], $attribute->operators) === [])) {
                throw new InvalidArgumentException('A page index requires a direct built-in equality or ordinal attribute.');
            }
        }

        if (($resource->pageIndexAttribute === null) !== ($resource->pageIndexName === null)) {
            throw new InvalidArgumentException('A page index requires both an equality attribute and its index name.');
        }

        if ($resource->pageIndexAttribute !== null) {
            $index = $resource->attributes[$resource->pageIndexAttribute] ?? null;

            if ($index === null || $index->relation !== null || $index->compiler !== null || ! in_array('equals', $index->operators, true)) {
                throw new InvalidArgumentException('A page index requires a registered direct scalar equality attribute.');
            }
        }

        self::assertIdentifiers([$resource->pagePrefixIndexName]);
        $prefix = $resource->attributes[$resource->pagePrefixAttribute ?? ''] ?? null;

        if ($resource->pagePrefixAttribute !== null || $resource->pagePrefixRelation !== null || $resource->pagePrefixIndexName !== null) {
            if ($prefix === null || $prefix->relation !== null || $prefix->compiler !== null
                || ! in_array('prefix', $prefix->operators, true)
                || $resource->pagePrefixRelation === null || $resource->pagePrefixIndexName === null) {
                throw new InvalidArgumentException('A prefix page index needs a direct built-in prefix attribute and an indexed prefix relation.');
            }

            $this->assertRelation($resource->pagePrefixRelation, $resource);
        }

        $this->resources[$resource->name] = $resource;
    }

    private function assertRelation(ResourceRelationData $relation, ResourceTypeData $resource): void
    {
        self::assertIdentifiers([$relation->table, $relation->recordColumn, $relation->scopeColumn, $relation->organisationColumn]);

        if (($resource->organisationColumn === null) !== ($relation->organisationColumn === null)) {
            throw new InvalidArgumentException('Registered resource relations must prove the candidate boundary.');
        }
    }
}
