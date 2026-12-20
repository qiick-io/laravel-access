<?php

declare(strict_types=1);

use Carbon\CarbonInterval;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Sleep;
use Illuminate\Validation\ValidationException;
use Qiick\Access\Passwords\PasswordSignInTimeboxService;
use Qiick\Access\Tests\Support\SpatieUser;

it('provides a 500 millisecond floor for Laravel session guards', function (): void {
    expect(PasswordSignInTimeboxService::minimumMicroseconds())->toBe(500_000);
});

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

it('clamps short configured durations and honours higher values', function (int $configuredMicroseconds, int $expectedMicroseconds): void {
    config()->set('auth.timebox_duration', $configuredMicroseconds);
    Sleep::fake();

    $start = microtime(true);
    app(PasswordSignInTimeboxService::class)->authenticate(fn (): ?SpatieUser => null);
    $elapsedMicroseconds = (microtime(true) - $start) * 1_000_000;

    Sleep::assertSlept(fn (CarbonInterval $duration): bool => $duration->totalMicroseconds + $elapsedMicroseconds >= $expectedMicroseconds - 1);
    Sleep::assertSlept(fn (CarbonInterval $duration): bool => $duration->totalMicroseconds <= $expectedMicroseconds);
})->with([[200_000, 500_000], [800_000, 800_000]]);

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
