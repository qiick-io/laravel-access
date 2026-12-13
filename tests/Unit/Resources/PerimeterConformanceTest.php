<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Qiick\Access\Data\ResourceTypeData;
use Qiick\Access\Resources\ResourcePredicateService;
use Qiick\Access\Testing\PerimeterConformanceService;
use Qiick\Access\Testing\ResourcePerimeterScanner;

it('requires a one-to-one inventory of observed surfaces and fixture expectations', function (array $inventory, array $adapterKeys, array $expectationKeys): void {
    $adapters = array_fill_keys($adapterKeys, static fn (): array => ['ids' => [1]]);
    $expected = array_fill_keys($expectationKeys, ['ids' => [1]]);

    expect(fn () => (new PerimeterConformanceService)->assertSurfaces($inventory, $adapters, $expected))
        ->toThrow(RuntimeException::class, 'The perimeter conformance inventory and fixtures must cover the same entry points.');
})->with([
    'empty inventory' => [[], [], []],
    'duplicate surface' => [['index', 'index'], ['index'], ['index']],
    'missing adapter' => [['index', 'api'], ['index'], ['index', 'api']],
    'missing expectations' => [['index', 'api'], ['index', 'api'], ['index']],
    'extra adapter' => [['index'], ['index', 'api'], ['index']],
    'extra expectation' => [['index'], ['index'], ['index', 'api']],
]);

it('compares exact observation types, key order and every surface', function (): void {
    $kit = new PerimeterConformanceService;
    $expected = ['index' => ['ids' => [1], 'count' => 1], 'api' => ['ids' => [2], 'count' => 1]];
    $adapters = ['index' => static fn (): array => $expected['index'],
        'api' => static fn (): array => ['ids' => ['2'], 'count' => 1]];

    expect(fn () => $kit->assertSurfaces(['index', 'api'], $adapters, $expected))
        ->toThrow(RuntimeException::class, 'Unexpected perimeter observation on api.');
    $adapters['api'] = static fn (): array => ['count' => 1, 'ids' => [2]];
    expect(fn () => $kit->assertSurfaces(['index', 'api'], $adapters, $expected))
        ->toThrow(RuntimeException::class, 'Unexpected perimeter observation on api.');
    $adapters['api'] = static fn (): array => $expected['api'];
    $kit->assertSurfaces(['index', 'api'], $adapters, $expected);
});

it('matches legacy term completeness for generated constant, partial and corrupt projections', function (): void {
    Schema::create('conformance_grants', static function (Blueprint $table): void {
        $table->id();
        $table->integer('term_count');
    });
    Schema::create('resource_grant_terms', static function (Blueprint $table): void {
        $table->integer('grant_id');
        $table->integer('branch');
        $table->integer('requirement');
        $table->string('constraint_name');
        $table->integer('constraint_version');
        $table->string('operator');
    });

    try {
        $constant = ['branch' => 0, 'requirement' => 0, 'constraint_name' => 'access.true',
            'constraint_version' => 1, 'operator' => 'constant_true'];
        $unknown = array_replace($constant, ['constraint_name' => 'unknown']);
        $projections = [[], [$constant], [$unknown], [$constant, $unknown],
            [$constant, array_replace($unknown, ['requirement' => 1])],
            [$constant, array_replace($unknown, ['branch' => 1])],
            [array_replace($constant, ['constraint_version' => 2])],
            [array_replace($constant, ['operator' => 'equals'])]];

        foreach ($projections as $position => $projection) {
            foreach ([0, 1, 2] as $termCount) {
                $grant = ($position * 3) + $termCount + 1;
                DB::table('conformance_grants')->insert(['id' => $grant, 'term_count' => $termCount]);

                foreach ($projection as $term) {
                    DB::table('resource_grant_terms')->insert(['grant_id' => $grant, ...$term]);
                }
            }
        }

        $resource = new ResourceTypeData('item', 'conformance_grants', 'id', null, ['read']);
        $predicates = new ResourcePredicateService;
        $reference = DB::table('conformance_grants as access_grant')->useWritePdo()->orderBy('id');
        $optimized = clone $reference;
        $predicates->terms($reference, $resource);
        $predicates->terms($optimized, $resource, hasUnrestrictedFastPath: true);
        $expected = $reference->pluck('id')->map(intval(...))->all();
        expect($expected)->toBe([5, 12, 18])
            ->and($optimized->pluck('id')->map(intval(...))->all())->toBe($expected);
    } finally {
        Schema::drop('resource_grant_terms');
        Schema::drop('conformance_grants');
    }
})->group('engines', 'perimeter-conformance');

it('observes both sides of the hidden-row change and invokes it only once', function (): void {
    $changes = 0;
    $observations = [];
    $expected = ['export' => ['total' => 1]];
    $adapter = static function () use (&$changes, &$observations): array {
        $observations[] = $changes;

        return ['total' => 1 + $changes];
    };
    $change = static function () use (&$changes): void {
        $changes++;
    };

    expect(fn () => (new PerimeterConformanceService)->assertHiddenRowsAreUnobservable(
        ['export'], ['export' => $adapter], $expected, $change,
    ))->toThrow(RuntimeException::class, 'Unexpected perimeter observation on export.')
        ->and($observations)->toBe([0, 1])->and($changes)->toBe(1);
});

it('identifies direct access and restoration at the exact source line', function (): void {
    $source = <<<'PHP'
<?php
use Illuminate\Queue\SerializesModels;
use SerializesModels;
// withoutGlobalScopes and DB::table('secret')
$method = 'not_a_token';
$model->withoutGlobalScopes();
DB::table( $table );
$db->table(static::TABLE);
table($table);
DB::table("secret");
DB::table('secret');
DB::table('secrets');
$sql = 'JOIN `secret` ON true';
$sql = 'update "another" set name = null';
$sql = 'from secrets';
$sql = 'from public.secret';
$sql = 'another';
$model->syncRoles($roles);
$model->toBase();
PHP;
    expect((new ResourcePerimeterScanner)->inspect($source, ['secret', 'another', 'another']))
        ->toBe([
            ['line' => 2, 'reason' => 'model-restoration'],
            ['line' => 3, 'reason' => 'model-restoration'],
            ['line' => 6, 'reason' => 'guarded-operation'],
            ['line' => 7, 'reason' => 'dynamic-table'],
            ['line' => 8, 'reason' => 'dynamic-table'],
            ['line' => 10, 'reason' => 'protected-table'],
            ['line' => 11, 'reason' => 'protected-table'],
            ['line' => 13, 'reason' => 'protected-table'],
            ['line' => 14, 'reason' => 'protected-table'],
            ['line' => 16, 'reason' => 'protected-table'],
            ['line' => 17, 'reason' => 'protected-table'],
            ['line' => 18, 'reason' => 'guarded-operation'],
            ['line' => 19, 'reason' => 'guarded-operation'],
        ])->and((new ResourcePerimeterScanner)->inspect('<?php $model->forPerimeter($request)->get();', ['secret']))->toBe([]);
});

it('flags each guarded query and membership escape hatch', function (string $operation): void {
    $scanner = new ResourcePerimeterScanner;
    expect($scanner->inspect('<?php $builder->'.$operation.'();', []))->toBe([['line' => 1, 'reason' => 'guarded-operation']]);
})->with([
    'withoutGlobalScope', 'withoutGlobalScopes', 'withoutGlobalScopesExcept',
    'newQueryWithoutScopes', 'newQueryForRestoration', 'assignRole', 'syncRoles', 'removeRole',
    'withoutPerimeter', 'getQuery', 'toBase', 'newPivotQuery', 'newPivotStatement', 'newPivotStatementForId', 'attach', 'detach', 'syncWithoutDetaching',
]);

it('distinguishes qualified literals and dynamic tables around comments and whitespace', function (): void {
    $source = <<<'PHP'
<?php
DB::table /* registered literal */ ( 'public.`secret` as protected' );
DB :: table ( /* computed at runtime */ $table );
DB::table ( 'unregistered' );
PHP;
    expect((new ResourcePerimeterScanner)->inspect($source, ['secret']))->toBe([
        ['line' => 2, 'reason' => 'protected-table'],
        ['line' => 3, 'reason' => 'dynamic-table'],
    ]);
});

it('flags raw writes to the protected group tables', function (): void {
    $source = <<<'PHP'
<?php
DB::table('user_groups')->update($attributes);
DB::statement('delete from user_group_user where user_id = ?', $members);
DB::table('user_group_role')->insert($assignments);
PHP;
    expect((new ResourcePerimeterScanner)->inspect($source, ['user_groups', 'user_group_user', 'user_group_role']))->toBe([
        ['line' => 2, 'reason' => 'protected-table'],
        ['line' => 3, 'reason' => 'protected-table'],
        ['line' => 4, 'reason' => 'protected-table'],
    ]);
});
