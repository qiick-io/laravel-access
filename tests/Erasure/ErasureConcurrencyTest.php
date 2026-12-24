<?php

declare(strict_types=1);

use Illuminate\Database\DeadlockException;
use Illuminate\Database\DetectsConcurrencyErrors;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\Access\Erasure\AccessEraser;
use Qiick\Access\Tests\Support\SpatieUser;

pest()->group('engines');

/*
 * The product wraps erasure and the user delete in one retryable
 * transaction (docs/adoption.md, "Fleet erasure"). A deadlock inside the
 * eraser must reach that retry as a concurrency error with its cause.
 */
it('lets the product retry an erasure that lost a deadlock', function (): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    $deadlock = new QueryException('testing', 'delete from "user_group_user"', [], new PDOException('SQLSTATE[40001]: Serialization failure: 1213 Deadlock found when trying to get lock; try restarting transaction', 40001));
    $hasFailed = false;
    DB::listen(function (QueryExecuted $query) use ($deadlock, &$hasFailed): void {
        if (! $hasFailed && str_contains($query->sql, 'user_group_user')) {
            $hasFailed = true;

            throw $deadlock;
        }
    });
    $detector = new class
    {
        use DetectsConcurrencyErrors;

        public function isConcurrencyError(Throwable $exception): bool
        {
            return $this->causedByConcurrencyError($exception);
        }
    };

    try {
        app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::DELETE);
        $thrown = null;
    } catch (Throwable $exception) {
        $thrown = $exception;
    }

    expect($thrown)->not->toBeNull()
        ->and($thrown->getPrevious() ?? $thrown)->toBeInstanceOf(QueryException::class)
        ->and($detector->isConcurrencyError($thrown))->toBeTrue();
});

/** Fails the first statement on user_group_user with this driver error. */
function failErasureQueryOnce(PDOException $driverError): void
{
    $hasFailed = false;
    DB::listen(function (QueryExecuted $query) use ($driverError, &$hasFailed): void {
        if (! $hasFailed && str_contains($query->sql, 'delete') && str_contains($query->sql, 'user_group_user')) {
            $hasFailed = true;

            throw new QueryException('testing', 'delete from user_group_user where note = ?', ['subject-marker'], $driverError);
        }
    });
}

function erasureDriverError(string $sqlState, string $message): PDOException
{
    $error = new PDOException($message);
    (new ReflectionProperty(Exception::class, 'code'))->setValue($error, $sqlState);

    return $error;
}

it('completes on the retry of the enclosing product transaction', function (): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    failErasureQueryOnce(erasureDriverError('40001', 'SQLSTATE[40001]: could not serialize access'));
    $attempts = 0;

    $report = DB::transaction(function () use ($user, &$attempts): mixed {
        $attempts++;

        return app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::DELETE);
    }, 3);

    expect($attempts)->toBe(2)->and($report)->not->toBeNull();
});

it('keeps the bindings out of every exception in the chain', function (string $sqlState, string $message, bool $isNested, int $code): void {
    $user = SpatieUser::query()->create(['email' => 'subject@example.test']);
    failErasureQueryOnce(erasureDriverError($sqlState, $message));
    $erase = static fn () => app(AccessEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), AccessEraser::DELETE);
    $thrown = null;

    try {
        $isNested ? DB::transaction($erase) : $erase();
    } catch (Throwable $exception) {
        $thrown = $exception;
    }

    expect($thrown)->toBeInstanceOf($code === -1 ? RuntimeException::class : DeadlockException::class);

    if ($code === -1) {
        expect($thrown->getMessage())->toBe("Access erasure database operation failed (SQLSTATE {$sqlState}).")
            ->and($thrown->getPrevious())->toBeNull();
    } else {
        expect($thrown->getCode())->toBe($code)
            ->and($thrown->getMessage())->toContain($message)
            ->and($thrown->getPrevious())->toBeInstanceOf(QueryException::class)
            ->and($thrown->getPrevious()->getBindings())->toBe([]);
    }

    for ($current = $thrown; $current !== null; $current = $current->getPrevious()) {
        expect($current->getMessage())->not->toContain('subject-marker');
    }
})->with([
    'serialization failure' => ['40001', 'could not serialize access', false, 40001],
    'serialization failure in a product transaction' => ['40001', 'could not serialize access', true, 40001],
    'PostgreSQL deadlock' => ['40P01', 'deadlock detected', false, 0],
    'PostgreSQL deadlock in a product transaction' => ['40P01', 'deadlock detected', true, 0],
    'constraint failure' => ['23503', 'foreign key violation', false, -1],
    'constraint failure in a product transaction' => ['23503', 'foreign key violation', true, -1],
]);
