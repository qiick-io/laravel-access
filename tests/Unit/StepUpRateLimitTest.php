<?php

declare(strict_types=1);

use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Qiick\Access\StepUp\StepUpRateLimitService;

test('step-up meters account and IP independently for each phase', function (bool $isVerify, int $maximum): void {
    config(['cache.default' => 'array']);
    $this->freezeTime();
    $limiter = new StepUpRateLimitService(app(RateLimiter::class));
    $request = static fn (string $ip): Request => Request::create('/user/step-up', server: ['REMOTE_ADDR' => $ip]);

    foreach (range(1, $maximum) as $index) {
        expect($limiter->allows($request('192.0.2.1'), "user-{$index}", $isVerify))->toBeTrue();
        expect($limiter->allows($request("198.51.100.{$index}"), 'account-limit', $isVerify))->toBeTrue();
    }

    expect($limiter->allows($request('192.0.2.1'), 'different-user', $isVerify))->toBeFalse()
        ->and($limiter->allows($request('203.0.113.1'), 'account-limit', $isVerify))->toBeFalse()
        ->and($limiter->allows($request('192.0.2.1'), 'account-limit', ! $isVerify))->toBeTrue();
    $this->travel(59)->seconds();
    expect($limiter->allows($request('192.0.2.1'), 'different-user', $isVerify))->toBeFalse();
    $this->travel(1)->seconds();
    expect($limiter->allows($request('192.0.2.1'), 'account-limit', $isVerify))->toBeTrue();
})->with([[false, 15], [true, 10]]);
