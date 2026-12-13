<?php

declare(strict_types=1);

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Qiick\Access\Data\PerimeterConstraintData;
use Qiick\Access\Data\PerimeterRequestData;
use Qiick\Access\Data\ResourceScopeData;
use Qiick\Access\Resources\PerimeterMemoService;

it('retains the exact constraint factory by request identity and named candidate until cleared', function (): void {
    $memo = new PerimeterMemoService;
    $request = new PerimeterRequestData('item', 'read', null, new ResourceScopeData('boundary'));
    $create = static fn (): PerimeterConstraintData => new PerimeterConstraintData(static fn (): Builder => DB::table('items'));
    $primary = $memo->constraint($request, null, $create);
    $narrow = $memo->constraint($request, 'items', $create);
    expect($narrow)->not->toBe($primary)
        ->and($memo->constraint($request, 'items', $create))->toBe($narrow)
        ->and($memo->constraint(clone $request, null, $create))->not->toBe($primary);

    $memo->flush();
    expect($memo->constraint($request, null, $create))->not->toBe($primary);
});

it('partitions live representative SQL by connection, statement and bindings', function (): void {
    $memo = new PerimeterMemoService;
    $eligible = static fn (): Builder => DB::table('resource_grants as access_grant')->where('principal_id', 'first');
    $first = $memo->representatives($eligible());
    $otherSubject = DB::table('resource_grants as access_grant')->where('principal_id', 'second');
    $otherPredicate = DB::table('resource_grants as access_grant')->where('audience', 'first');
    $anotherConnection = clone DB::connection();
    $otherDatabase = $anotherConnection->table('resource_grants as access_grant')->where('principal_id', 'first');
    expect($memo->representatives($eligible()))->toBe($first)
        ->and($memo->representatives($otherSubject))->not->toBe($first)
        ->and($memo->representatives($otherPredicate))->not->toBe($first)
        ->and($memo->representatives($otherDatabase))->not->toBe($first);

    $memo->flush();
    expect($memo->representatives($eligible()))->not->toBe($first);
});

it('bounds both memo tables during a long scope while retaining existing entries at capacity', function (): void {
    $memo = new PerimeterMemoService;
    $request = new PerimeterRequestData('item', 'read', null, new ResourceScopeData('boundary'));
    $create = static fn (): PerimeterConstraintData => new PerimeterConstraintData(static fn (): Builder => DB::table('items'));
    $eligible = static fn (int $subject): Builder => DB::table('resource_grants as access_grant')->where('principal_id', $subject);
    $firstConstraint = $memo->constraint($request, '1', $create);
    $firstRepresentatives = $memo->representatives($eligible(1));

    for ($position = 2; $position <= 128; $position++) {
        $memo->constraint($request, (string) $position, $create);
        $memo->representatives($eligible($position));
    }

    expect($memo->constraint($request, '1', $create))->toBe($firstConstraint)
        ->and($memo->representatives($eligible(1)))->toBe($firstRepresentatives);

    $memo->constraint($request, '129', $create);
    $memo->representatives($eligible(129));
    expect($memo->constraint($request, '1', $create))->not->toBe($firstConstraint)
        ->and($memo->representatives($eligible(1)))->not->toBe($firstRepresentatives);
});
