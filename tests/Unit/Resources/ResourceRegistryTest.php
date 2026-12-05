<?php

declare(strict_types=1);

use Illuminate\Database\Query\Builder;
use Qiick\Access\Contracts\ResourceConstraintCompilerContract;
use Qiick\Access\Data\PerimeterActorData;
use Qiick\Access\Data\PerimeterConstraintData;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceCredentialWitnessData;
use Qiick\Access\Data\ResourceRelationData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Data\ResourceSourceData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Enums\GrantSubjectEnum;
use Qiick\Access\Resources\RegisteredSqlExpression;
use Qiick\Access\Resources\ResourceRegistryService;

const REGISTRY_BOUNDARY = 'c0d8c7d1-2be2-4c97-9349-2b46d334620e';

it('accepts verified boundary-less and scoped requests and leaves human actors uncredentialed', function (): void {
    $boundary = new ResourceScopeData('boundary');
    $scope = new ResourceScopeData('project', REGISTRY_BOUNDARY);
    expect((new PerimeterRequestData('item', 'read', null, $boundary))->organisationId)->toBeNull()
        ->and((new PerimeterRequestData('item', 'read', REGISTRY_BOUNDARY, $scope))->scope)->toBe($scope);
    $actor = new PerimeterActorData(REGISTRY_BOUNDARY, null, 'web');
    expect($actor->isDelegated)->toBeFalse()->and($actor->isCredential)->toBeFalse();
});

it('rejects invalid and mixed-case UUIDs at both request and scope boundaries', function (string $identifier): void {
    expect(fn () => new ResourceScopeData('project', $identifier))->toThrow(InvalidArgumentException::class, 'Invalid resource scope.')
        ->and(fn () => new PerimeterRequestData('item', 'read', $identifier, new ResourceScopeData('boundary')))
        ->toThrow(InvalidArgumentException::class, 'Invalid resource boundary.');
})->with(['uuid ' => 'invalid', 'uppercase' => strtoupper(REGISTRY_BOUNDARY), 'trailing space' => REGISTRY_BOUNDARY.' ']);

it('pairs each resource scope with exactly the permitted key shape', function (): void {
    expect(fn () => new ResourceScopeData('project'))->toThrow(InvalidArgumentException::class, 'Invalid resource scope.')
        ->and(fn () => new ResourceScopeData('boundary', REGISTRY_BOUNDARY))->toThrow(InvalidArgumentException::class, 'Invalid resource scope.');
});

it('rejects invalid SQL identifiers in every registered credential witness column', function (string $column): void {
    $identifiers = ['table' => 'api_keys', 'credentialId' => 12, 'version' => 9, $column => 'invalid.column'];
    expect(fn () => new ResourceCredentialWitnessData(...$identifiers))
        ->toThrow(InvalidArgumentException::class, 'Invalid registered credential SQL identifier.');
})->with(['table', 'idColumn', 'versionColumn', 'ceilingColumn', 'revokedColumn', 'expiresColumn', 'organisationColumn']);

it('accepts portable SQL identifiers and permits a witness without a tenant column', function (): void {
    $table = '_'.str_repeat('k', 62);
    expect((new ResourceCredentialWitnessData($table, 12, 9, organisationColumn: null))->table)->toBe($table)
        ->and(fn () => new ResourceCredentialWitnessData($table.'k', 12, 9))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new ResourceCredentialWitnessData('9keys', 12, 9))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new ResourceCredentialWitnessData('api_keys'."\n", 12, 9))->toThrow(InvalidArgumentException::class);
});

it('returns a fresh primary-connection query and the proper subject witness column', function (): void {
    $builder = new PerimeterConstraintData(static fn () => DB::table('document'));
    $first = $builder->query()->where('id', 11);
    $next = $builder->query();
    expect($first)->not->toBe($next)->and($first->useWritePdo)->toBeTrue()
        ->and($next->wheres)->toBe([])
        ->and(array_map(static fn (GrantSubjectEnum $subject): string => $subject->column(), GrantSubjectEnum::cases()))
        ->toBe(['principal_id', 'user_group_id', 'role_id', 'audience']);
});

it('preserves trusted SQL expressions and rejects blank compiler output', function (): void {
    $expression = '(select  1)';
    expect((new RegisteredSqlExpression($expression))->getValue(DB::connection()->getQueryGrammar()))->toBe($expression)
        ->and(fn () => new RegisteredSqlExpression(''))->toThrow(InvalidArgumentException::class, 'A registered SQL expression must contain')
        ->and(fn () => new RegisteredSqlExpression(" \n\t "))->toThrow(InvalidArgumentException::class, 'A registered SQL expression must contain');
});

it('registers ordered resources and refuses unknown namespaces', function (): void {
    $tenantRelation = new ResourceRelationData('document_projects', 'document_id', 'project_id', 'organisation_id');
    $globalRelation = new ResourceRelationData('global_paths', 'document_id', 'directory_id', null);
    $global = new ResourceTypeData('global.file', 'global_files', 'id', null, ['read'], scopes: ['directory' => $globalRelation]);
    $tenant = new ResourceTypeData('tenant.file', 'tenant_files', 'id', 'organisation_id', ['read', 'export'],
        bundles: ['read-only@1' => ['read'], 'exporter@9999' => ['read', 'export']],
        scopes: ['project' => $tenantRelation, 'domain' => 'domain_id'],
        attributes: ['access.level' => new ResourceAttributeData('visibility', 'text', ['at_most'], version: 65535, order: ['public', 'private'], relation: $tenantRelation)]);
    $registry = new ResourceRegistryService([$global, $tenant], sources: ['acl.import' => new ResourceSourceData('acl')],
        audiences: ['employee'], ownerRequiredTypes: ['service'], revision: 1);
    expect($registry->types())->toBe([$global, $tenant])
        ->and($registry->find('tenant.file'))->toBe($tenant)
        ->and($registry->find('tenant'))->toBeNull()
        ->and((new ResourceRegistryService([]))->ownerRequiredTypes)->toBe(['agent', 'service']);
});

it('rejects invalid registry kind, identity, action and scope declarations at boot', function (Closure $construct, string $message): void {
    expect($construct)->toThrow(InvalidArgumentException::class, $message);
})->with([
    'zero revision' => [fn () => new ResourceRegistryService([], revision: 0), 'A resource registry needs a positive revision.'],
    'invalid audience' => [fn () => new ResourceRegistryService([], audiences: ['Staff']), 'Invalid registered resource name.'],
    'invalid owner type' => [fn () => new ResourceRegistryService([], ownerRequiredTypes: ['9agent']), 'Invalid registered resource name.'],
    'invalid source name' => [fn () => new ResourceRegistryService([], sources: ['Legacy' => new ResourceSourceData]), 'Invalid registered resource name.'],
    'reserved manual source' => [fn () => new ResourceRegistryService([], sources: ['manual' => new ResourceSourceData]), 'Manual grant provenance is reserved.'],
    'invalid resource definition' => [fn () => new ResourceRegistryService([new ResourceTypeData('Files', 'files', 'id', null, ['read'])]), 'Invalid registered resource name.'],
    'duplicate resource name' => [fn () => new ResourceRegistryService(array_fill(0, 2, new ResourceTypeData('files', 'files', 'id', null, ['read']))), 'Duplicate, reserved, or actionless resource type.'],
    'reserved resource' => [fn () => new ResourceRegistryService([new ResourceTypeData('access.owner-equivalent', 'files', 'id', null, ['read'])]), 'Duplicate, reserved, or actionless resource type.'],
    'actionless resource' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, [])]), 'Duplicate, reserved, or actionless resource type.'],
    'invalid action' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['9write'])]), 'Invalid registered resource name.'],
    'unversioned bundle' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'], ['all' => ['read']])]), 'Invalid resource action bundle.'],
    'empty bundle' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'], ['all@1' => []])]), 'Invalid resource action bundle.'],
    'foreign bundle action' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'], ['all@1' => ['write']])]), 'Invalid resource action bundle.'],
    'reserved scope' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'], scopes: ['boundary' => 'folder_id'])]), 'Boundary scope is reserved.'],
    'invalid scope name' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'], scopes: ['Folder' => 'folder_id'])]), 'Invalid registered resource name.'],
    'invalid scope identifier' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'], scopes: ['folder' => 'files.folder_id'])]), 'Invalid resource SQL identifier.'],
    'invalid candidate name' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'], candidateTables: ['Narrow' => 'files_narrow'])]), 'Invalid registered resource name.'],
    'invalid candidate relation' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'], candidateTables: ['narrow' => 'other.files'])]), 'Invalid resource SQL identifier.'],
    'tenant relation missing its organisation' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', 'organisation_id', ['read'],
        scopes: ['folder' => new ResourceRelationData('folders', 'id', 'folder_id', null)])]), 'Registered resource relations must prove the candidate boundary.'],
    'global relation has an organisation' => [fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'],
        scopes: ['folder' => new ResourceRelationData('folders', 'id', 'folder_id', 'organisation_id')])]), 'Registered resource relations must prove the candidate boundary.'],
]);

it('rejects invalid identifiers in every qualified registry field', function (string $definition, string $column): void {
    $sourceFields = ['table' => 'source_records', $column => 'invalid.identifier'];
    $resource = ['name' => 'files', 'table' => 'files', 'recordColumn' => 'id', 'organisationColumn' => 'organisation_id', 'actions' => ['read'], $column => 'invalid.identifier'];
    $relation = ['table' => 'folders', 'recordColumn' => 'id', 'scopeColumn' => 'folder_id', 'organisationColumn' => 'organisation_id', $column => 'invalid.identifier'];
    $construct = match ($definition) {
        'source' => static fn () => new ResourceRegistryService([], sources: ['legacy' => new ResourceSourceData(...$sourceFields)]),
        'resource' => static fn () => new ResourceRegistryService([new ResourceTypeData(...$resource)]),
        'attribute' => static fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', null, ['read'],
            attributes: ['label' => new ResourceAttributeData('invalid.column', 'text', ['equals'])])]),
        'relation' => static fn () => new ResourceRegistryService([new ResourceTypeData('files', 'files', 'id', 'organisation_id', ['read'],
            scopes: ['folder' => new ResourceRelationData(...$relation)])]),
    };
    expect($construct)->toThrow(InvalidArgumentException::class, 'Invalid resource SQL identifier.');
})->with([
    ['source', 'table'], ['source', 'publicIdColumn'], ['source', 'slotColumn'], ['source', 'revisionColumn'], ['source', 'organisationColumn'], ['source', 'principalColumn'],
    ['resource', 'table'], ['resource', 'recordColumn'], ['resource', 'organisationColumn'], ['resource', 'fieldColumn'], ['attribute', 'column'],
    ['relation', 'table'], ['relation', 'recordColumn'], ['relation', 'scopeColumn'], ['relation', 'organisationColumn'],
]);

it('rejects ambiguous attribute names, types, versions and operator definitions', function (string $name, ResourceAttributeData $attribute, string $message): void {
    $resource = new ResourceTypeData('files', 'files', 'id', null, ['read'], scopes: ['folder' => 'folder_id'], attributes: [$name => $attribute]);
    expect(fn () => new ResourceRegistryService([$resource]))->toThrow(InvalidArgumentException::class, $message);
})->with([
    ['Label', new ResourceAttributeData('label', 'text', ['equals']), 'Invalid registered resource name.'],
    ['folder', new ResourceAttributeData('folder', 'text', ['equals']), 'Invalid registered resource constraint.'],
    ['access.true', new ResourceAttributeData('folder', 'text', ['equals']), 'Invalid registered resource constraint.'],
    ['access.role-binding', new ResourceAttributeData('folder', 'text', ['equals']), 'Invalid registered resource constraint.'],
    ['access.any-of', new ResourceAttributeData('folder', 'text', ['equals']), 'Invalid registered resource constraint.'],
    ['records', new ResourceAttributeData('count', 'array', ['equals']), 'Invalid registered resource constraint.'],
    ['records', new ResourceAttributeData('count', 'integer', ['equals'], version: 0), 'Invalid registered resource constraint.'],
    ['records', new ResourceAttributeData('count', 'integer', ['equals'], version: 65536), 'Invalid registered resource constraint.'],
    ['records', new ResourceAttributeData('count', 'integer', ['unknown']), 'Invalid registered resource constraint.'],
    ['records', new ResourceAttributeData('count', 'integer', ['prefix']), 'Resource operator does not match its registered operand.'],
    ['records', new ResourceAttributeData('count', 'integer', ['not_prefix']), 'Resource operator does not match its registered operand.'],
    ['records', new ResourceAttributeData('count', 'integer', ['contains']), 'Resource operator does not match its registered operand.'],
    ['records', new ResourceAttributeData('count', 'integer', ['at_most'], order: ['public']), 'Resource operator does not match its registered operand.'],
    ['records', new ResourceAttributeData('count', 'integer', ['at_least'], order: ['public']), 'Resource operator does not match its registered operand.'],
    ['records', new ResourceAttributeData('count', 'text', ['at_least']), 'Resource operator does not match its registered operand.'],
    ['records', new ResourceAttributeData('count', 'text', ['at_most'], order: ['public', 'public']), 'Resource operator does not match its registered operand.'],
    ['global-label', new ResourceAttributeData('label', 'text', ['equals'], relation: new ResourceRelationData('labels', 'file_id', 'tag_id', 'organisation_id')), 'Registered resource relations must prove the candidate boundary.'],
]);

it('accepts each scalar type and rejects reserved or malformed custom operator names', function (): void {
    $attributes = [];

    foreach (['text', 'uuid', 'integer', 'decimal', 'boolean', 'datetime'] as $type) {
        $attributes[$type] = new ResourceAttributeData($type, $type, ['equals']);
    }

    $resource = new ResourceTypeData('files', 'files', 'id', null, ['read'], attributes: $attributes);
    expect((new ResourceRegistryService([$resource]))->find('files'))->toBe($resource);
    $compiler = new class implements ResourceConstraintCompilerContract
    {
        public function constrain(Builder $predicate, string $operator, string $candidateColumn, string $operandColumn): void {}
    };

    foreach (['contains_constant_', 'constant_true', 'Bad'] as $operator) {
        $custom = new ResourceTypeData('files', 'files', 'id', null, ['read'], attributes: [
            'label' => new ResourceAttributeData('label', 'text', [$operator], compiler: $compiler),
        ]);

        if ($operator === 'contains_constant_') {
            expect((new ResourceRegistryService([$custom]))->find('files'))->toBe($custom);
        } else {
            expect(fn () => new ResourceRegistryService([$custom]))->toThrow(InvalidArgumentException::class, 'Invalid registered resource operator.');
        }
    }
});

it('requires a direct built-in equality attribute for the indexed page path', function (?ResourceAttributeData $attribute): void {
    $attributes = $attribute === null ? [] : ['label' => $attribute];
    $resource = new ResourceTypeData('files', 'files', 'id', null, ['read'], attributes: $attributes, pageIndexAttribute: 'label', pageIndexName: 'files_label_index');
    expect(fn () => new ResourceRegistryService([$resource]))->toThrow(InvalidArgumentException::class, 'A page index requires a registered direct scalar equality attribute.');
})->with([
    'missing attribute' => [null],
    'unindexed predicate kind' => [new ResourceAttributeData('label', 'text', ['prefix'])],
    'related facts' => [new ResourceAttributeData('label', 'text', ['equals'], relation: new ResourceRelationData('labels', 'file_id', 'tag_id', null))],
    'custom equals' => [new ResourceAttributeData('label', 'text', ['equals'], compiler: new class implements ResourceConstraintCompilerContract
    {
        public function constrain(Builder $predicate, string $operator, string $candidateColumn, string $operandColumn): void {}
    })],
]);

it('requires a qualified page index name and matching equality declaration', function (array $declaration, string $message): void {
    $resource = new ResourceTypeData('files', 'files', 'id', null, ['read'], ...$declaration);
    expect(fn () => new ResourceRegistryService([$resource]))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'missing index name' => [['pageIndexAttribute' => 'label'], 'A page index requires both an equality attribute and its index name.'],
    'missing index attribute' => [['pageIndexName' => 'documents_by_area'], 'A page index requires both an equality attribute and its index name.'],
    'unsafe index name' => [['pageIndexName' => 'documents.by_area'], 'Invalid resource SQL identifier.'],
]);

it('requires a complete and boundary-safe prefix index descriptor', function (array $overrides, string $message): void {
    $requirements = array_replace([
        'name' => 'files', 'table' => 'files', 'recordColumn' => 'id', 'organisationColumn' => 'organisation_id',
        'actions' => ['read'], 'attributes' => ['path' => new ResourceAttributeData('path', 'text', ['prefix'])],
        'pagePrefixAttribute' => 'path', 'pagePrefixRelation' => new ResourceRelationData('file_prefixes', 'file_id', 'prefix', 'organisation_id'),
        'pagePrefixIndexName' => 'file_prefix_lookup',
    ], $overrides);
    expect(fn () => new ResourceRegistryService([new ResourceTypeData(...$requirements)]))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'missing attribute' => [['pagePrefixAttribute' => null], 'A prefix page index needs'],
    'missing relation' => [['pagePrefixRelation' => null], 'A prefix page index needs'],
    'missing index' => [['pagePrefixIndexName' => null], 'A prefix page index needs'],
    'invalid index name' => [['pagePrefixIndexName' => 'file.prefixes'], 'Invalid resource SQL identifier.'],
    'cross-boundary relation' => [['pagePrefixRelation' => new ResourceRelationData('file_prefixes', 'file_id', 'prefix', null)], 'Registered resource relations must prove'],
    'no built-in prefix' => [['attributes' => ['path' => new ResourceAttributeData('path', 'text', ['equals'])]], 'A prefix page index needs'],
    'relation-backed attribute' => [['attributes' => ['path' => new ResourceAttributeData('path', 'text', ['prefix'], relation: new ResourceRelationData('files', 'id', 'prefix', 'organisation_id'))]], 'A prefix page index needs'],
]);
