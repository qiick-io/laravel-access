<?php

declare(strict_types=1);

use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Qiick\Access\StepUp\StepUpRateLimitService;
use Qiick\Access\StepUp\StepUpStoreService;

test('step-up meters account and shared IP independently for each phase', function (bool $isVerify, int $accountMaximum, int $ipMaximum): void {
    config(['cache.default' => 'array']);
    $this->freezeTime();
    $limiter = new StepUpRateLimitService(app(RateLimiter::class));
    $request = static fn (string $ip): Request => Request::create('/user/step-up', server: ['REMOTE_ADDR' => $ip]);

    foreach (range(1, $ipMaximum) as $index) {
        expect($limiter->allows($request('192.0.2.1'), "user-{$index}", $isVerify))->toBeTrue();
    }

    foreach (range(1, $accountMaximum) as $index) {
        expect($limiter->allows($request("198.51.100.{$index}"), 'account-limit', $isVerify))->toBeTrue();
    }

    expect($limiter->allows($request('192.0.2.1'), 'different-user', $isVerify))->toBeFalse()
        ->and($limiter->allows($request('203.0.113.1'), 'account-limit', $isVerify))->toBeFalse()
        ->and($limiter->allows($request('192.0.2.1'), 'account-limit', ! $isVerify))->toBeTrue();
    $this->travel(59)->seconds();
    expect($limiter->allows($request('192.0.2.1'), 'different-user', $isVerify))->toBeFalse();
    $this->travel(1)->seconds();
    expect($limiter->allows($request('192.0.2.1'), 'account-limit', $isVerify))->toBeTrue();
})->with([[false, 15, 300], [true, 10, 200]]);

test('step-up reserves a separate Laravel limiter namespace for each phase and dimension', function (): void {
    config(['cache.default' => 'array']);
    $cacheLimiter = app(RateLimiter::class);
    $limiter = new StepUpRateLimitService($cacheLimiter);
    $request = Request::create('/step-up', server: ['REMOTE_ADDR' => null]);
    $account = StepUpStoreService::accountKey('1');
    $ip = hash('sha256', '');

    expect($limiter->allows($request, '1', false))->toBeTrue()
        ->and($cacheLimiter->attempts("access:step-up:begin:account:{$account}"))->toBe(1)
        ->and($cacheLimiter->attempts("access:step-up:begin:ip:{$ip}"))->toBe(1)
        ->and($limiter->allows($request, '1', true))->toBeTrue()
        ->and($cacheLimiter->attempts("access:step-up:verify:account:{$account}"))->toBe(1)
        ->and($cacheLimiter->attempts("access:step-up:verify:ip:{$ip}"))->toBe(1)
        ->and($limiter->allowsUnboundCallbackAudit($request, '1'))->toBeTrue()
        ->and($cacheLimiter->attempts("access:step-up:unbound-callback:account:{$account}"))->toBe(1)
        ->and($cacheLimiter->attempts("access:step-up:unbound-callback:ip:{$ip}"))->toBe(1);
});

test('verify submissions have their own account ceiling', function (): void {
    config(['cache.default' => 'array']);
    $this->freezeTime();
    $cacheLimiter = app(RateLimiter::class);
    $limiter = new StepUpRateLimitService($cacheLimiter);

    foreach (range(1, 60) as $index) {
        expect($limiter->allowsVerifySubmission('account'))->toBeTrue();
    }

    expect($limiter->allowsVerifySubmission('account'))->toBeFalse()
        ->and($limiter->allowsVerifySubmission('other'))->toBeTrue()
        ->and($cacheLimiter->attempts('access:step-up:verify-submission:account:'.StepUpStoreService::accountKey('account')))->toBe(60)
        ->and($limiter->allows(Request::create('/step-up'), 'account', true))->toBeTrue();
    $this->travel(59)->seconds();
    expect($limiter->allowsVerifySubmission('account'))->toBeFalse();
    $this->travel(1)->seconds();
    expect($limiter->allowsVerifySubmission('account'))->toBeTrue();
});

test('unbound provider callback audits have independent account and gateway ceilings', function (): void {
    config(['cache.default' => 'array']);
    $this->freezeTime();
    $limiter = new StepUpRateLimitService(app(RateLimiter::class));
    $request = static fn (string $ip): Request => Request::create('/step-up', server: ['REMOTE_ADDR' => $ip]);

    foreach (range(1, 5) as $index) {
        expect($limiter->allowsUnboundCallbackAudit($request("198.51.100.{$index}"), 'account'))->toBeTrue();
    }

    expect($limiter->allowsUnboundCallbackAudit($request('203.0.113.1'), 'account'))->toBeFalse();

    foreach (range(1, 100) as $index) {
        expect($limiter->allowsUnboundCallbackAudit($request('203.0.113.1'), "user-{$index}"))->toBeTrue();
    }

    expect($limiter->allowsUnboundCallbackAudit($request('203.0.113.1'), null))->toBeFalse()
        ->and($limiter->allows($request('203.0.113.1'), 'account', true))->toBeTrue();
    $this->travel(59)->seconds();
    expect($limiter->allowsUnboundCallbackAudit($request('203.0.113.1'), 'account'))->toBeFalse()
        ->and($limiter->allowsUnboundCallbackAudit($request('203.0.113.1'), null))->toBeFalse();
    $this->travel(1)->seconds();
    expect($limiter->allowsUnboundCallbackAudit($request('203.0.113.1'), 'account'))->toBeTrue();
});

test('a request that loses the race for the last slot is refused by its count', function (): void {
    $cacheLimiter = Mockery::mock(RateLimiter::class);
    $cacheLimiter->shouldReceive('tooManyAttempts')->andReturn(false);
    $cacheLimiter->shouldReceive('hit')->once()->andReturn(61);

    expect(new StepUpRateLimitService($cacheLimiter)->allowsVerifySubmission('account'))->toBeFalse();
});
