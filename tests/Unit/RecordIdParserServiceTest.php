<?php

declare(strict_types=1);

use Illuminate\Foundation\Http\Middleware\TrimStrings;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\ValidationException;
use Qiick\Access\RecordIdParserService;
use Qiick\Access\Rules\RecordIdRule;

const CANONICAL_UUID = '01a2a20e-bab3-7f68-8bb0-7e7c724b43b2';

/** Values PHP or Laravel would coerce to an ID, and values that are none. */
dataset('not integer ids', [
    'true' => [true],
    'false' => [false],
    'null' => [null],
    'whole float' => [1.0],
    'fractional float' => [1.5],
    'zero' => [0],
    'negative int' => [-1],
    'array' => [[1]],
    'empty string' => [''],
    'blank string' => ['  '],
    'zero string' => ['0'],
    'leading zero' => ['01'],
    'signed' => ['+1'],
    'negative string' => ['-1'],
    'leading space' => [' 1'],
    'trailing space' => ['1 '],
    'trailing newline' => ["1\n"],
    'decimal string' => ['1.0'],
    'exponent string' => ['1e3'],
    'hex string' => ['0x1'],
    'above int range' => ['9223372036854775808'],
    'uuid' => [CANONICAL_UUID],
]);

dataset('not uuids', [
    'true' => [true],
    'null' => [null],
    'int' => [1],
    'float' => [1.0],
    'array' => [[CANONICAL_UUID]],
    'empty string' => [''],
    'uppercase' => [strtoupper(CANONICAL_UUID)],
    'braces' => ['{'.CANONICAL_UUID.'}'],
    'no dashes' => [str_replace('-', '', CANONICAL_UUID)],
    'leading space' => [' '.CANONICAL_UUID],
    'trailing newline' => [CANONICAL_UUID."\n"],
    'non-hex' => ['01a2a20e-bab3-7f68-8bb0-7e7c724b43bg'],
    'digits' => ['12'],
]);

it('reads positive ints and canonical digit strings as integer ids', function (): void {
    expect(RecordIdParserService::integer(1))->toBe(1)
        ->and(RecordIdParserService::integer(PHP_INT_MAX))->toBe(PHP_INT_MAX)
        ->and(RecordIdParserService::integer('42'))->toBe(42)
        ->and(RecordIdParserService::integer('10'))->toBe(10)
        ->and(RecordIdParserService::integer((string) PHP_INT_MAX))->toBe(PHP_INT_MAX);
});

it('refuses values that are not canonical integer ids', function (mixed $value): void {
    expect(RecordIdParserService::integer($value))->toBeNull();
})->with('not integer ids');

it('reads canonical lowercase uuids', function (): void {
    expect(RecordIdParserService::uuid(CANONICAL_UUID))->toBe(CANONICAL_UUID)
        ->and(RecordIdParserService::uuid('00000000-0000-0000-0000-000000000000'))->toBe('00000000-0000-0000-0000-000000000000');
});

it('refuses values that are not canonical uuids', function (mixed $value): void {
    expect(RecordIdParserService::uuid($value))->toBeNull();
})->with('not uuids');

it('reads a list of ids in order', function (): void {
    expect(RecordIdParserService::integerList(['3', 1, '2'], 'user_ids'))->toBe([3, 1, 2])
        ->and(RecordIdParserService::integerList([], 'user_ids'))->toBe([])
        ->and(RecordIdParserService::uuidList([CANONICAL_UUID], 'group_ids'))->toBe([CANONICAL_UUID]);
});

it('names the first entry that is not an id', function (): void {
    expect(fn () => RecordIdParserService::integerList(['1', 1.0, true], 'user_ids'))
        ->toThrow(function (ValidationException $exception): void {
            expect($exception->errors())->toBe(['user_ids.1' => ['The user_ids.1 must be a positive whole number written with digits only.']]);
        });

    expect(fn () => RecordIdParserService::uuidList([CANONICAL_UUID, strtoupper(CANONICAL_UUID)], 'group_ids'))
        ->toThrow(function (ValidationException $exception): void {
            expect($exception->errors())->toBe(['group_ids.1' => ['The group_ids.1 must be a UUID in lowercase.']]);
        });
});

it('names the field when the input is not a list', function (mixed $values): void {
    expect(fn () => RecordIdParserService::integerList($values, 'user_ids'))
        ->toThrow(function (ValidationException $exception): void {
            expect($exception->errors())->toBe(['user_ids' => ['The user_ids must be a list of IDs.']]);
        });

    expect(fn () => RecordIdParserService::uuidList($values, 'group_ids'))
        ->toThrow(function (ValidationException $exception): void {
            expect(array_keys($exception->errors()))->toBe(['group_ids']);
        });
})->with([['1'], [null], [CANONICAL_UUID], [['a' => '5']], [[1 => '5']]]);

/** @return list<string> */
function recordIdErrors(mixed $value, RecordIdRule $rule): array
{
    return Validator::make(['id' => $value], ['id' => [$rule]])->errors()->get('id');
}

it('validates integer ids in a form request as the parser reads them', function (mixed $value): void {
    expect(recordIdErrors($value, RecordIdRule::integer()))
        ->toBe(['The id must be a positive whole number written with digits only.']);
})->with('not integer ids');

it('validates uuids in a form request as the parser reads them', function (mixed $value): void {
    expect(recordIdErrors($value, RecordIdRule::uuid()))->toBe(['The id must be a UUID in lowercase.']);
})->with('not uuids');

it('passes canonical ids', function (): void {
    expect(recordIdErrors('42', RecordIdRule::integer()))->toBe([])
        ->and(recordIdErrors(42, RecordIdRule::integer()))->toBe([])
        ->and(recordIdErrors(CANONICAL_UUID, RecordIdRule::uuid()))->toBe([]);
});

it('fails a missing field and leaves an optional one to sometimes', function (): void {
    expect(Validator::make([], ['id' => [RecordIdRule::integer()]])->errors()->has('id'))->toBeTrue()
        ->and(Validator::make([], ['id' => ['sometimes', RecordIdRule::integer()]])->errors()->has('id'))->toBeFalse();
});

it('validates every entry of a list with a wildcard', function (): void {
    $errors = Validator::make(['ids' => ['1', '01', 2.0, '3']], ['ids.*' => [RecordIdRule::integer()]])->errors();

    expect($errors->keys())->toBe(['ids.1', 'ids.2']);
});

/** The README's FormRequest rules, through the HTTP kernel and its global TrimStrings middleware. */
function registerRecordIdRoute(): void
{
    Route::post('test-record-ids', static function (Request $request) {
        $validated = $request->validate([
            'user_ids' => ['required', 'list'],
            'user_ids.*' => [RecordIdRule::integer()],
            'group_id' => [RecordIdRule::uuid()],
        ]);

        return response()->json([
            'user_ids' => RecordIdParserService::integerList($validated['user_ids'], 'user_ids'),
            'group_id' => RecordIdParserService::uuid($validated['group_id']),
        ]);
    });
}

it('reads canonical ids from a request', function (): void {
    registerRecordIdRoute();

    $this->postJson('/test-record-ids', ['user_ids' => ['2', 3], 'group_id' => CANONICAL_UUID])
        ->assertOk()->assertExactJson(['user_ids' => [2, 3], 'group_id' => CANONICAL_UUID]);
});

it('refuses a scalar or keyed id list in a request', function (mixed $userIds): void {
    registerRecordIdRoute();

    $this->postJson('/test-record-ids', ['user_ids' => $userIds, 'group_id' => CANONICAL_UUID])
        ->assertUnprocessable()->assertOnlyJsonValidationErrors(['user_ids']);
})->with([
    'scalar' => ['5'],
    'keyed' => [['a' => '5']],
    'skipped index' => [[1 => '5']],
]);

it('refuses padded ids in a request only when they are exempt from trimming', function (): void {
    registerRecordIdRoute();
    $padded = ['user_ids' => [' 2'], 'group_id' => ' '.CANONICAL_UUID];

    $this->postJson('/test-record-ids', $padded)->assertOk()->assertExactJson(['user_ids' => [2], 'group_id' => CANONICAL_UUID]);

    TrimStrings::except(['group_id', 'user_ids.*']);

    try {
        $this->postJson('/test-record-ids', $padded)->assertUnprocessable()->assertOnlyJsonValidationErrors(['user_ids.0', 'group_id']);
    } finally {
        TrimStrings::flushState();
    }
});
