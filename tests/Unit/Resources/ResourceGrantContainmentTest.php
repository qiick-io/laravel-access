<?php

declare(strict_types=1);

use Qiick\Access\Data\ResourceAttributeData;
use Qiick\Access\Data\ResourceGrantData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Enums\GrantEffectEnum;
use Qiick\Access\Enums\GrantSubjectEnum;
use Qiick\Access\Resources\ResourceGrantContainmentService;
use Qiick\Access\Resources\ResourceGrantTermsService;
use Qiick\Access\Resources\ResourceRegistryService;

const DELEGATION_ACTOR = 'd90bd4a8-6fd5-49ba-8997-14dae8099d4b';
const DELEGATION_BOUNDARY = 'c0d8c7d1-2be2-4c97-9349-2b46d334620e';
const DELEGATION_SCOPE = 'acd22009-871b-44e1-af8b-27522881cadd';

/** Provides one complete authority for independent counterexamples. */
function delegatedAuthority(array $overrides = []): ResourceGrantData
{
    return new ResourceGrantData(...array_replace([
        'subjectKind' => GrantSubjectEnum::Principal,
        'subject' => DELEGATION_ACTOR,
        'organisationId' => DELEGATION_BOUNDARY,
        'resourceType' => 'documents',
        'scope' => new ResourceScopeData('folder', DELEGATION_SCOPE),
        'actionKey' => 'reading',
        'effect' => GrantEffectEnum::Allow,
        'bundleVersion' => 1,
        'startsAt' => new DateTimeImmutable('2026-03-04 10:00:00 UTC'),
        'expiresAt' => new DateTimeImmutable('2026-03-06 10:00:00 UTC'),
    ], $overrides));
}

/** The two compared grants must use the same registered policy vocabulary. */
function delegationContainment(): ResourceGrantContainmentService
{
    $resource = new ResourceTypeData('documents', 'documents', 'id', 'organisation_id', ['read', 'export'],
        ['reading@1' => ['read'], 'reading@2' => ['read', 'export']],
        scopes: ['folder' => 'folder_id', 'project' => 'project_id'],
        attributes: [
            'area' => new ResourceAttributeData('area', 'text', ['equals', 'prefix'], order: ['south', 'south/orders']),
            'path' => new ResourceAttributeData('path', 'text', ['equals', 'prefix']),
            'level' => new ResourceAttributeData('level', 'text', ['equals', 'at_most', 'at_least'], order: ['public', 'private', 'secret']),
        ]);

    return new ResourceGrantContainmentService(new ResourceRegistryService([$resource]), new ResourceGrantTermsService);
}

it('refuses to prove delegation across each independent grant boundary', function (array $authorityOverrides, array $delegationOverrides): void {
    expect(delegationContainment()->covers(delegatedAuthority($authorityOverrides), delegatedAuthority($delegationOverrides)))->toBeFalse();
})->with([
    'denied authority' => [['effect' => GrantEffectEnum::Deny], []],
    'denied delegation' => [[], ['effect' => GrantEffectEnum::Deny]],
    'different organisation' => [[], ['organisationId' => null]],
    'different resource' => [[], ['resourceType' => 'projects']],
    'unknown resource' => [['resourceType' => 'projects'], ['resourceType' => 'projects']],
    'different scope' => [[], ['scope' => new ResourceScopeData('project', DELEGATION_SCOPE)]],
    'different scope key' => [[], ['scope' => new ResourceScopeData('folder', DELEGATION_ACTOR)]],
    'wider boundary scope' => [[], ['scope' => new ResourceScopeData('boundary')]],
    'unbounded starts at' => [[], ['startsAt' => null]],
    'earlier starts at' => [[], ['startsAt' => new DateTimeImmutable('2026-03-04 09:59:59 UTC')]],
    'unbounded expiry' => [[], ['expiresAt' => null]],
    'later expiry' => [[], ['expiresAt' => new DateTimeImmutable('2026-03-06 10:00:01 UTC')]],
    'same bundle later version' => [[], ['bundleVersion' => 2]],
    'same version different action' => [[], ['actionKey' => 'other']],
]);

it('proves complete delegations with exact or narrower scope and windows', function (): void {
    $service = delegationContainment();
    $unbounded = delegatedAuthority(['scope' => new ResourceScopeData('boundary'), 'startsAt' => null, 'expiresAt' => null]);
    $bounded = delegatedAuthority();
    $oneDay = delegatedAuthority(['startsAt' => new DateTimeImmutable('2026-03-04 10:00:01 UTC'),
        'expiresAt' => new DateTimeImmutable('2026-03-06 09:59:59 UTC')]);
    expect($service->covers($unbounded, $bounded))->toBeTrue()
        ->and($service->covers($bounded, $bounded))->toBeTrue()
        ->and($service->covers($bounded, $oneDay))->toBeTrue();
});

it('compares singleton allowlists and ordinal references without promoting a false term', function (): void {
    $service = delegationContainment();
    $documents = static fn (array $constraints): ResourceGrantData => delegatedAuthority(['constraints' => $constraints]);
    $allowlist = static fn (array $values): array => ['version' => 1, 'mode' => 'allowlist', 'values' => $values];
    $wide = $documents(['area' => $allowlist(['north', 'south'])]);
    $narrow = $documents(['area' => $allowlist(['south'])]);
    $threeAreas = $documents(['area' => $allowlist(['north', 'south', 'east'])]);
    expect($service->covers($threeAreas, $wide))->toBeTrue()
        ->and($service->covers($wide, $narrow))->toBeTrue()
        ->and($service->covers($narrow, $wide))->toBeFalse()
        ->and($service->covers($narrow, $narrow))->toBeTrue()
        ->and($service->covers($wide, $documents(['area' => $allowlist(['south', 'west'])])))->toBeFalse()
        ->and($service->covers($documents(['area' => $allowlist([])]), $narrow))->toBeFalse()
        ->and($service->covers($wide, $documents([])))->toBeFalse();

    foreach (['at_most', 'at_least'] as $operator) {
        $public = $documents(['level' => ['version' => 1, 'operator' => $operator, 'level' => 'public']]);
        $private = $documents(['level' => ['version' => 1, 'operator' => $operator, 'level' => 'private']]);
        expect($service->covers($private, $public))->toBe($operator === 'at_most')
            ->and($service->covers($public, $private))->toBe($operator === 'at_least');
    }
});

it('requires proof for alternative branches, cross-axis or unrelated operators', function (): void {
    $service = delegationContainment();
    $documents = static fn (array $constraints): ResourceGrantData => delegatedAuthority(['constraints' => $constraints]);
    $allowlist = static fn (array $values): array => ['version' => 1, 'mode' => 'allowlist', 'values' => $values];
    $prefix = static fn (string $prefix): array => ['version' => 1, 'operator' => 'prefix', 'value' => $prefix];
    $both = $documents(['area' => $allowlist(['north', 'south']), 'path' => $allowlist(['legal'])]);
    $wide = $documents(['area' => $allowlist(['north', 'south'])]);
    $narrow = $documents(['area' => $allowlist(['south'])]);
    $alternate = $documents(['access.any-of' => [['area' => $allowlist(['south'])], ['area' => $allowlist(['north'])]]]);
    expect($service->covers($both, $narrow))->toBeFalse()
        ->and($service->covers($wide, $both))->toBeFalse()
        ->and($service->covers($alternate, $narrow))->toBeFalse()
        ->and($service->covers($wide, $alternate))->toBeFalse()
        ->and($service->covers($wide, $documents(['path' => $allowlist(['south'])])))->toBeFalse()
        ->and($service->covers($wide, $documents(['area' => $prefix('south')])))->toBeFalse()
        ->and($service->covers($documents(['area' => $prefix('south')]), $documents(['area' => $prefix('south/orders')])))->toBeFalse()
        ->and($service->covers($documents(['area' => $prefix('south/orders')]), $documents(['area' => $prefix('south')])))->toBeFalse()
        ->and($service->covers($both, $both))->toBeTrue();
});
