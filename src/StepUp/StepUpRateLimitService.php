<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;

/**
 * Keep request limits separate from the durable verification failure budgets.
 *
 * @internal
 */
final class StepUpRateLimitService
{
    private const int BEGIN_LIMIT = 15;

    private const int VERIFY_LIMIT = 10;

    private const int PER_MINUTE = 60;

    public function __construct(private readonly RateLimiter $limiter) {}

    public function allows(Request $request, string $userId, bool $isVerify): bool
    {
        $phase = $isVerify ? 'verify' : 'begin';
        $maximum = $isVerify ? self::VERIFY_LIMIT : self::BEGIN_LIMIT;
        $account = 'access:step-up:'.$phase.':account:'.StepUpStoreService::accountKey($userId);
        $ip = 'access:step-up:'.$phase.':ip:'.hash('sha256', (string) $request->ip());

        if ($this->limiter->tooManyAttempts($account, $maximum) || $this->limiter->tooManyAttempts($ip, $maximum)) {
            return false;
        }

        $this->limiter->hit($account, self::PER_MINUTE);
        $this->limiter->hit($ip, self::PER_MINUTE);

        return true;
    }
}
