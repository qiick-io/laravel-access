<?php

declare(strict_types=1);

namespace Qiick\Access\Data;

use Illuminate\Database\Eloquent\Model;

/** Immutable schema of a product resource protected by the SQL perimeter.
 *
 * @api
 */
final readonly class ResourceTypeData
{
    /**
     * @param  list<string>  $actions
     * @param  array<string, list<string>>  $bundles  References use name@version.
     * @param  array<string, string|ResourceRelationData>  $scopes
     * @param  array<string, ResourceAttributeData>  $attributes
     * @param  class-string<Model>|null  $model
     * @param  array<string, string>  $candidateTables  Named read relations exposing the same policy facts for a subset of records.
     */
    public function __construct(
        public string $name,
        public string $table,
        public string $recordColumn,
        public ?string $organisationColumn,
        public array $actions,
        public array $bundles = [],
        public array $scopes = [],
        public array $attributes = [],
        public ?string $model = null,
        public ?string $fieldColumn = null,
        public ?string $parentType = null,
        public ?string $pageIndexAttribute = null,
        public ?string $pageIndexName = null,
        public ?string $pagePrefixAttribute = null,
        public ?ResourceRelationData $pagePrefixRelation = null,
        public ?string $pagePrefixIndexName = null,
        public array $candidateTables = [],
    ) {}
}
