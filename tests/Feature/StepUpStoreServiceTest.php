<?php

declare(strict_types=1);

use Illuminate\Encryption\Encrypter;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Qiick\Access\StepUp\StepUpStateService;
use Qiick\Access\StepUp\StepUpStoreService;

beforeEach(function (): void {
    $migration = require dirname(__DIR__, 2).'/database/migrations/step-up/2026_12_13_000000_create_access_step_up_states_table.php';
    $migration->up();
});

afterEach(function (): void {
    DB::connection()->getSchemaBuilder()->dropIfExists(StepUpStoreService::TABLE);
});

it('retries only retryable lock failures up to the step-up store attempt limit', function (int $failures, bool $isConcurrencyError, int $expectedAttempts): void {
    $attempts = 0;
    $calls = 0;
    $failure = $isConcurrencyError
        ? new PDOException('Serialization failure', 40001)
        : new RuntimeException('Unexpected write failure');
    DB::connection()->beforeExecuting(static function (string $sql) use ($failure, $failures, &$attempts): void {
        if (str_starts_with(strtolower($sql), 'insert') && str_contains($sql, StepUpStoreService::TABLE) && ++$attempts <= $failures) {
            throw $failure;
        }
    });

    $write = static function () use (&$calls): string {
        return app(StepUpStoreService::class)->write('17', static function (StepUpStateService $state) use (&$calls): string {
            $calls++;
            $state->put('observed', true);

            return 'committed';
        });
    };

    if ($expectedAttempts > $failures) {
        expect($write())->toBe('committed');
    } else {
        expect($write)->toThrow($failure::class, $failure->getMessage());
    }

    expect($attempts)->toBe($expectedAttempts)
        ->and($calls)->toBe($expectedAttempts > $failures ? 1 : 0);
})->with([
    'two transient failures' => [2, true, 3],
    'retry budget exhausted' => [3, true, 3],
    'nonretryable failure' => [1, false, 1],
]);

it('does not repeat a step-up mutation after its operation throws a concurrency error', function (): void {
    $calls = 0;
    $write = static function () use (&$calls): void {
        app(StepUpStoreService::class)->write('17', static function (StepUpStateService $state) use (&$calls): void {
            $calls++;
            $state->put('observed', true);

            if ($calls === 1) {
                throw new PDOException('Serialization failure', 40001);
            }
        });
    };

    expect($write)->toThrow(PDOException::class, 'Serialization failure')
        ->and($calls)->toBe(1)
        ->and(DB::table(StepUpStoreService::TABLE)->count())->toBe(0);
});

it('lets the outer transaction owner handle a lock failure during step-up', function (): void {
    $attempts = 0;
    DB::connection()->beforeExecuting(static function (string $sql) use (&$attempts): void {
        if (str_starts_with(strtolower($sql), 'insert') && str_contains($sql, StepUpStoreService::TABLE) && ++$attempts === 1) {
            throw new PDOException('Serialization failure', 40001);
        }
    });

    DB::beginTransaction();

    try {
        expect(fn () => app(StepUpStoreService::class)->write('17', static fn (): string => 'unexpected commit'))
            ->toThrow(PDOException::class, 'Serialization failure')
            ->and($attempts)->toBe(1);
    } finally {
        DB::rollBack();
    }
});

it('migrates the newest available step-up state and queries each previous account key once', function (): void {
    $account = '17';
    $store = app(StepUpStoreService::class);
    $currentEncrypter = Crypt::getFacadeRoot();
    $older = new Encrypter(random_bytes(32), 'aes-256-cbc');
    $newer = new Encrypter(random_bytes(32), 'aes-256-cbc');

    try {
        Crypt::swap($older);
        $olderAccount = StepUpStoreService::accountKey($account);
        $store->write($account, static fn (StepUpStateService $state) => $state->put('observed', 'older'));
        Crypt::swap($newer);
        $newerAccount = StepUpStoreService::accountKey($account);
        $store->write($account, static fn (StepUpStateService $state) => $state->put('observed', 'newer'));

        $current = new Encrypter(random_bytes(32), 'aes-256-cbc');
        Crypt::swap($current->previousKeys([$newer->getKey(), $older->getKey(), $newer->getKey(), $current->getKey()]));
        $currentAccount = StepUpStoreService::accountKey($account);

        // An unlocked look finds the same state and leaves the rows alone.
        expect($store->read($account, static fn (StepUpStateService $state) => $state->take('observed')))->toBe('newer')
            ->and(DB::table(StepUpStoreService::TABLE)->count())->toBe(2);

        DB::flushQueryLog();
        DB::enableQueryLog();
        expect($store->write($account, static fn (StepUpStateService $state) => $state->get('observed')))->toBe('newer');
        $historyQuery = collect(DB::getQueryLog())->first(fn (array $query): bool => str_contains(strtolower($query['query']), 'where') && str_contains(strtolower($query['query']), ' in ('));
        expect($historyQuery['bindings'])->toBe([$newerAccount, $olderAccount])
            ->and(DB::table(StepUpStoreService::TABLE)->pluck('account_key')->all())->toBe([$currentAccount]);
    } finally {
        DB::disableQueryLog();
        Crypt::swap($currentEncrypter);
    }
});

it('reads step-up state from the write connection and treats a missing row as empty', function (): void {
    $store = app(StepUpStoreService::class);
    $read = static fn (): mixed => $store->read('17', static fn (StepUpStateService $state): mixed => $state->get('observed'));
    expect($read())->toBeNull();
    $store->write('17', static fn (StepUpStateService $state) => $state->put('observed', 'fresh'));

    // A replica that lags behind has nothing yet, here not even the table.
    DB::connection()->setReadPdo(new PDO('sqlite::memory:'));

    try {
        expect($read())->toBe('fresh');
    } finally {
        DB::connection()->setReadPdo(null);
    }
});
