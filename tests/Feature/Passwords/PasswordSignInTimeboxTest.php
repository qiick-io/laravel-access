<?php

declare(strict_types=1);

use Carbon\CarbonInterval;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Sleep;
use Illuminate\Validation\ValidationException;
use Qiick\Access\Passwords\PasswordSignInTimeboxService;
use Qiick\Access\Tests\Support\SpatieUser;

it('pads password sign-in failures to the shared minimum', function (?string $submittedPassword): void {
    // Keep the verification work cheap enough to exercise padding in CI.
    $hash = Hash::make('lantern-meadows-river', ['memory' => 1024, 'time' => 1]);
    Sleep::fake();

    $start = microtime(true);
    $user = app(PasswordSignInTimeboxService::class)->authenticate(function () use ($submittedPassword, $hash): ?SpatieUser {
        return $submittedPassword !== null && Hash::check($submittedPassword, $hash) ? new SpatieUser : null;
    });
    $elapsedMicroseconds = (microtime(true) - $start) * 1_000_000;

    expect($user)->toBeNull();
    Sleep::assertSlept(fn (CarbonInterval $duration): bool => $duration->totalMicroseconds + $elapsedMicroseconds >= 499_999);
})->with([
    'unknown account' => [null],
    'one verification pass' => ['lantern-meadows-typo'],
    'two verification passes' => ['ｌantern-meadows-typo'],
]);

it('pads failures for supported config values within the 500 ms to 5 s range', function (mixed $configuredMicroseconds, int $expectedMicroseconds): void {
    config()->set('auth.timebox_duration', $configuredMicroseconds);
    $signInTimebox = app(PasswordSignInTimeboxService::class);
    Sleep::fake();

    $start = microtime(true);
    $result = $signInTimebox->authenticate(fn (): ?SpatieUser => null);
    $elapsedMicroseconds = (microtime(true) - $start) * 1_000_000;

    expect($result)->toBeNull();
    Sleep::assertSlept(fn (CarbonInterval $duration): bool => $duration->totalMicroseconds + $elapsedMicroseconds >= $expectedMicroseconds - 1);
    Sleep::assertSlept(fn (CarbonInterval $duration): bool => $duration->totalMicroseconds <= $expectedMicroseconds);
})->with([
    'short duration' => [200_000, 500_000],
    'integer override' => [800_000, 800_000],
    'numeric environment string' => ['600000', 600_000],
    'whole float' => [600000.0, 600_000],
    'fractional float' => [600000.75, 600_000],
    'null' => [null, 500_000],
    'nonnumeric string' => ['invalid', 500_000],
    'not a number' => [NAN, 500_000],
    'infinity' => [INF, 500_000],
    'oversized duration' => [50_000_000, 5_000_000],
    'beyond the integer range' => [PHP_FLOAT_MAX, 5_000_000],
]);

it('returns successful sign-ins early without shortening subsequent failures', function (): void {
    $signInTimebox = app(PasswordSignInTimeboxService::class);
    $user = new SpatieUser;
    Sleep::fake();

    expect($signInTimebox->authenticate(fn (): SpatieUser => $user))->toBe($user);
    Sleep::assertNeverSlept();

    $exception = ValidationException::withMessages(['email' => 'Sign-in failed.']);
    expect(fn (): ?SpatieUser => $signInTimebox->authenticate(fn () => throw $exception))->toThrow($exception);
    Sleep::assertSleptTimes(1);
});
