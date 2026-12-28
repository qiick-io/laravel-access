<?php

declare(strict_types=1);

use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Resources\ResourceGrantIntegrityService;
use Qiick\Access\Resources\ResourceGrantTermsService;

/** Provides one registry vocabulary for the grant envelope and its indexed operands. */
function typedGrantResource(): ResourceTypeData
{
    return new ResourceTypeData('documents', 'documents', 'id', 'organisation_id', ['read'], attributes: [
        'name' => new ResourceAttributeData('name', 'text', ['equals', 'prefix', 'not_prefix', 'empty', 'not_empty'], version: 2),
        'visibility' => new ResourceAttributeData('visibility', 'text', ['at_most', 'at_least'], order: ['public', 'private']),
        'team' => new ResourceAttributeData('team_id', 'uuid', ['equals']),
        'revision' => new ResourceAttributeData('revision', 'integer', ['equals', 'greater_than']),
        'rate' => new ResourceAttributeData('rate', 'decimal', ['equals']),
        'is_listed' => new ResourceAttributeData('is_listed', 'boolean', ['equals']),
        'published' => new ResourceAttributeData('published_at', 'datetime', ['equals']),
    ]);
}

it('verifies persisted grant terms against the encoded constraint', function (): void {
    $resource = typedGrantResource();
    $constraints = ['is_listed' => ['version' => 1, 'operator' => 'equals', 'value' => false]];
    $encoded = app(ResourceGrantTermsService::class)->encode($resource, $constraints);
    $digest = ResourceGrantTermsService::digest($encoded['canonical']);
    $row = (object) [...array_reverse($encoded['terms'][0], preserve_keys: true), 'grant_id' => 42, 'value_boolean' => '0'];
    $integrity = app(ResourceGrantIntegrityService::class);

    expect($integrity->matchesStoredTerms($resource, $constraints, $digest, 1, [$row]))->toBeTrue()
        ->and($integrity->matchesStoredTerms($resource, $constraints, $digest, 2, [$row]))->toBeFalse()
        ->and($integrity->matchesStoredTerms($resource, $constraints, 'wrong-digest', 1, [$row]))->toBeFalse()
        ->and($integrity->matchesStoredTerms(null, $constraints, $digest, 1, [$row]))->toBeFalse();

    $row->value_boolean = '1';
    expect($integrity->matchesStoredTerms($resource, $constraints, $digest, 1, [$row]))->toBeFalse();
});

it('encodes branch, term and operand coordinates without turning an empty allowlist into any', function (): void {
    $encode = new ResourceGrantTermsService;
    $limits = [
        'access.any-of' => [
            ['name' => ['version' => 2, 'mode' => 'allowlist', 'values' => ['zulu', 'alpha']], 'is_listed' => ['version' => 1, 'operator' => 'equals', 'value' => false]],
            ['name' => ['version' => 2, 'mode' => 'allowlist', 'values' => []]],
        ],
    ];
    $encoded = $encode->encode(typedGrantResource(), $limits);

    expect($encoded['canonical'])->toBe('{"access.any-of":[{"is_listed":{"version":1,"operator":"equals","value":false},"name":{"version":2,"mode":"allowlist","values":["zulu","alpha"]}},{"name":{"version":2,"mode":"allowlist","values":[]}}]}')
        ->and(array_column($encoded['terms'], 'branch'))->toBe([0, 0, 0, 1])
        ->and(array_column($encoded['terms'], 'requirement'))->toBe([0, 1, 1, 0])
        ->and(array_column($encoded['terms'], 'position'))->toBe([0, 0, 1, 0])
        ->and(array_column($encoded['terms'], 'constraint_name'))->toBe(['is_listed', 'name', 'name', 'name'])
        ->and(array_column($encoded['terms'], 'constraint_version'))->toBe([1, 2, 2, 2])
        ->and(array_column($encoded['terms'], 'operator'))->toBe(['equals', 'equals', 'equals', 'constant_false'])
        ->and(array_column($encoded['terms'], 'operand_type'))->toBe(['boolean', 'text', 'text', 'none'])
        ->and(array_column($encoded['terms'], 'value_boolean'))->toBe([false, null, null, null])
        ->and(array_column($encoded['terms'], 'value_text'))->toBe([null, 'zulu', 'alpha', null])
        ->and($encode->encode(null, [])['canonical'])->toBe('{}');
});

it('canonicalizes an explicitly unrestricted alternative after validating every branch', function (): void {
    $encode = new ResourceGrantTermsService;
    $nested = ['access.any-of' => [
        ['name' => ['version' => 2, 'mode' => 'any']],
        ['name' => ['version' => 2, 'mode' => 'allowlist', 'values' => []]],
    ]];
    expect($encode->encode(typedGrantResource(), $nested))->toBe($encode->encode(typedGrantResource(), []));
});

it('keeps remaining requirements after an explicit any and encodes an unrestricted term exactly', function (): void {
    $encode = new ResourceGrantTermsService;
    $restricted = ['revision' => ['version' => 1, 'operator' => 'equals', 'value' => 10]];
    $unrestricted = $encode->encode(typedGrantResource(), []);
    expect($encode->encode(typedGrantResource(), ['name' => ['version' => 2, 'mode' => 'any'], ...$restricted]))
        ->toBe($encode->encode(typedGrantResource(), $restricted))
        ->and($unrestricted['terms'])->toBe([[
            'branch' => 0, 'requirement' => 0, 'position' => 0, 'constraint_name' => 'access.true',
            'constraint_version' => 1, 'operator' => 'constant_true', 'operand_type' => 'none',
            'value_text' => null, 'value_uuid' => null, 'value_integer' => null, 'value_decimal' => null,
            'value_boolean' => null, 'value_datetime' => null,
        ]]);
});

it('encodes the internal role-binding operand without a resource attribute override', function (): void {
    $identity = 'ac2450cc-ba42-4fc7-b1df-e7cf5c67fd91';
    $encoded = (new ResourceGrantTermsService)->encode(null, [
        'access.role-binding' => ['version' => 1, 'mode' => 'allowlist', 'values' => [$identity]],
    ]);

    expect($encoded['terms'][0])->toMatchArray(['constraint_name' => 'access.role-binding', 'value_uuid' => $identity]);
});

it('builds typed terms with their canonical operator and exact stored value', function (string $attribute, array $payload, string $storageType, mixed $value): void {
    $encoded = (new ResourceGrantTermsService)->encode(typedGrantResource(), [$attribute => $payload]);
    $term = $encoded['terms'][0];
    $operator = $payload['operator'] ?? 'equals';

    expect($encoded['terms'])->toHaveCount(1)
        ->and($term['operand_type'])->toBe($storageType)
        ->and($term['operator'])->toBe($operator)
        ->and($term['constraint_version'])->toBe($payload['version']);

    foreach (['text', 'uuid', 'integer', 'decimal', 'boolean', 'datetime'] as $type) {
        expect($term["value_{$type}"])->toBe($type === $storageType ? $value : null);
    }

    $payload = ['version' => $payload['version'], 'operator' => $operator] + $payload;
    expect($encoded['canonical'])->toBe(json_encode([$attribute => $payload], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
})->with([
    'compares path segments' => ['name', ['version' => 2, 'operator' => 'prefix', 'value' => 'legal/forms'], 'text', 'legal/forms'],
    'matches a case-sensitive UUID' => ['team', ['version' => 1, 'operator' => 'equals', 'value' => 'ac2450cc-ba42-4fc7-b1df-e7cf5c67fd91'], 'uuid', 'ac2450cc-ba42-4fc7-b1df-e7cf5c67fd91'],
    'compares integers' => ['revision', ['version' => 1, 'operator' => 'greater_than', 'value' => -12], 'integer', -12],
    'preserves decimal precision' => ['rate', ['version' => 1, 'operator' => 'equals', 'value' => '-9999999999999999.12345678'], 'decimal', '-9999999999999999.12345678'],
    'preserves booleans' => ['is_listed', ['version' => 1, 'operator' => 'equals', 'value' => true], 'boolean', true],
    'preserves UTC instants' => ['published', ['version' => 1, 'operator' => 'equals', 'value' => '2024-02-29 12:31:06'], 'datetime', '2024-02-29 12:31:06'],
    'preserves an ordinal reference' => ['visibility', ['version' => 1, 'operator' => 'at_least', 'level' => 'public'], 'text', 'public'],
    'matches empty' => ['name', ['version' => 2, 'operator' => 'empty'], 'none', null],
    'matches nonempty' => ['name', ['version' => 2, 'operator' => 'not_empty'], 'none', null],
]);

it('rejects malformed or oversized alternative branches', function (array $envelope, string $message): void {
    expect(fn () => (new ResourceGrantTermsService)->encode(typedGrantResource(), $envelope))
        ->toThrow(InvalidArgumentException::class, $message);
})->with([
    'scalar alternatives' => [['access.any-of' => 'one'], 'Invalid resource constraint branches.'],
    'associative alternatives' => [['access.any-of' => ['one' => []]], 'Invalid resource constraint branches.'],
    'empty alternatives' => [['access.any-of' => []], 'Invalid resource constraint branches.'],
    'too many alternatives' => [['access.any-of' => array_fill(0, 17, [])], 'Invalid resource constraint branches.'],
    'mixed envelope' => [['access.any-of' => [[]], 'revision' => []], 'Invalid resource constraint branches.'],
    'null alternatives' => [['access.any-of' => null], 'Invalid resource constraint branches.'],
    'implicit unrestricted branch' => [['access.any-of' => [[]]], 'Each resource constraint branch must be an object.'],
    'scalar branch' => [['access.any-of' => [1]], 'Each resource constraint branch must be an object.'],
    'list branch' => [['access.any-of' => [[1]]], 'Each resource constraint branch must be an object.'],
    'too many terms' => [['access.any-of' => array_fill(0, 9, ['name' => ['version' => 2, 'mode' => 'allowlist', 'values' => array_fill(0, 64, 'name')]])], 'Too many resource constraint terms.'],
    'one term past the limit' => [['access.any-of' => [
        ...array_fill(0, 8, ['name' => ['version' => 2, 'mode' => 'allowlist', 'values' => array_fill(0, 64, 'name')]]),
        ['name' => ['version' => 2, 'operator' => 'equals', 'value' => 'last']],
    ]], 'Too many resource constraint terms.'],
]);

it('accepts the exact branch, allowlist, operand and projected-term limits', function (): void {
    $encode = new ResourceGrantTermsService;
    $envelope = ['access.any-of' => array_fill(0, 8, ['name' => ['version' => 2, 'mode' => 'allowlist', 'values' => array_fill(0, 64, str_repeat('a', 512))]])];
    expect($encode->encode(typedGrantResource(), $envelope)['terms'])->toHaveCount(512)
        ->and($encode->encode(typedGrantResource(), ['access.any-of' => array_fill(0, 16, ['name' => ['version' => 2, 'mode' => 'allowlist', 'values' => ['name']]])])['terms'])->toHaveCount(16);
});

it('rejects shapes or operand types outside the registered schema', function (string $attribute, mixed $payload, string $message): void {
    expect(fn () => (new ResourceGrantTermsService)->encode(typedGrantResource(), [$attribute => $payload]))
        ->toThrow(InvalidArgumentException::class, $message);
})->with([
    'unknown attribute' => ['unknown', [], 'Unknown resource constraint or version.'],
    'wrong version' => ['name', ['version' => 1, 'value' => 'form'], 'Unknown resource constraint or version.'],
    'string version' => ['name', ['version' => '2', 'value' => 'form'], 'Unknown resource constraint or version.'],
    'scalar payload' => ['name', 'form', 'Unknown resource constraint or version.'],
    'unknown operator' => ['name', ['version' => 2, 'operator' => 'contains', 'value' => 'form'], 'Unsupported resource constraint operator.'],
    'non-text operator' => ['name', ['version' => 2, 'operator' => true, 'value' => 'form'], 'Unsupported resource constraint operator.'],
    'any with operands' => ['name', ['version' => 2, 'mode' => 'any', 'values' => []], 'Malformed resource constraint envelope.'],
    'role binding with any' => ['access.role-binding', ['version' => 1, 'mode' => 'any'], 'Malformed resource constraint envelope.'],
    'role binding with scalar' => ['access.role-binding', ['version' => 1, 'operator' => 'equals', 'value' => 'ac2450cc-ba42-4fc7-b1df-e7cf5c67fd91'], 'Malformed resource constraint envelope.'],
    'scalar allowlist' => ['name', ['version' => 2, 'mode' => 'allowlist', 'values' => 'form'], 'Malformed resource constraint envelope.'],
    'associative allowlist' => ['name', ['version' => 2, 'mode' => 'allowlist', 'values' => ['one' => 'form']], 'Malformed resource constraint envelope.'],
    'large allowlist' => ['name', ['version' => 2, 'mode' => 'allowlist', 'values' => array_fill(0, 65, 'form')], 'Malformed resource constraint envelope.'],
    'allowlist with explicit operator' => ['name', ['version' => 2, 'mode' => 'allowlist', 'operator' => 'equals', 'values' => ['form']], 'Malformed resource constraint envelope.'],
    'ordinal unknown level' => ['visibility', ['version' => 1, 'operator' => 'at_most', 'level' => 'unknown'], 'Malformed resource constraint envelope.'],
    'ordinal scalar form' => ['visibility', ['version' => 1, 'operator' => 'at_most', 'value' => 'public'], 'Malformed resource constraint envelope.'],
    'ordinal extra property' => ['visibility', ['version' => 1, 'operator' => 'at_most', 'level' => 'public', 'value' => 'public'], 'Malformed resource constraint envelope.'],
    'empty with operand' => ['name', ['version' => 2, 'operator' => 'empty', 'value' => 'form'], 'Malformed resource constraint envelope.'],
    'wrong payload key' => ['name', ['version' => 2, 'operator' => 'equals', 'operand' => 'form'], 'Malformed resource constraint envelope.'],
    'too many payload keys' => ['name', ['version' => 2, 'operator' => 'equals', 'value' => 'form', 'extra' => 1], 'Malformed resource constraint envelope.'],
    'value with an empty allowlist' => ['name', ['version' => 2, 'value' => ['nested' => 'form'], 'values' => []], 'Malformed resource constraint envelope.'],
    'value with an unknown key instead of the operator' => ['name', ['version' => 2, 'value' => 'form', 'extra' => 1], 'Malformed resource constraint envelope.'],
    'null equality' => ['name', ['version' => 2, 'operator' => 'equals', 'value' => null], 'Invalid typed resource constraint operand.'],
    'scalar equality string' => ['name', ['version' => 2, 'operator' => 'equals', 'value' => 1], 'Invalid typed resource constraint operand.'],
    'oversized text' => ['name', ['version' => 2, 'operator' => 'equals', 'value' => str_repeat('a', 513)], 'Invalid typed resource constraint operand.'],
    'non UTF-8' => ['name', ['version' => 2, 'operator' => 'equals', 'value' => "\xff"], 'Invalid typed resource constraint operand.'],
    'embedded NUL' => ['name', ['version' => 2, 'operator' => 'equals', 'value' => "a\0b"], 'Invalid typed resource constraint operand.'],
    'uppercase UUID' => ['team', ['version' => 1, 'operator' => 'equals', 'value' => 'AC2450CC-BA42-4FC7-B1DF-E7CF5C67FD91'], 'Invalid typed resource constraint operand.'],
    'malformed UUID' => ['team', ['version' => 1, 'operator' => 'equals', 'value' => 'other'], 'Invalid typed resource constraint operand.'],
    'non-string UUID' => ['team', ['version' => 1, 'operator' => 'equals', 'value' => 2], 'Invalid typed resource constraint operand.'],
    'string integer' => ['revision', ['version' => 1, 'operator' => 'equals', 'value' => '1'], 'Invalid typed resource constraint operand.'],
    'float precision' => ['rate', ['version' => 1, 'operator' => 'equals', 'value' => 1.25], 'Invalid typed resource constraint operand.'],
    'decimal overflow' => ['rate', ['version' => 1, 'operator' => 'equals', 'value' => '10000000000000000'], 'Invalid typed resource constraint operand.'],
    'decimal scale' => ['rate', ['version' => 1, 'operator' => 'equals', 'value' => '1.000000001'], 'Invalid typed resource constraint operand.'],
    'numeric boolean' => ['is_listed', ['version' => 1, 'operator' => 'equals', 'value' => 1], 'Invalid typed resource constraint operand.'],
    'integer instant' => ['published', ['version' => 1, 'operator' => 'equals', 'value' => 20240220], 'Invalid typed resource constraint operand.'],
    'alternate instant format' => ['published', ['version' => 1, 'operator' => 'equals', 'value' => '2024-02-29T12:31:06'], 'Invalid typed resource constraint operand.'],
    'normalized impossible date' => ['published', ['version' => 1, 'operator' => 'equals', 'value' => '2023-02-29 12:31:06'], 'Invalid typed resource constraint operand.'],
    'path with empty segment' => ['name', ['version' => 2, 'operator' => 'prefix', 'value' => 'a//b'], 'Invalid canonical path prefix.'],
    'path with upward traversal' => ['name', ['version' => 2, 'operator' => 'not_prefix', 'value' => 'a/../b'], 'Invalid canonical path prefix.'],
    'path with current segment' => ['name', ['version' => 2, 'operator' => 'prefix', 'value' => './b'], 'Invalid canonical path prefix.'],
]);
