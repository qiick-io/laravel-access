<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Illuminate\Cache\RateLimiter;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;

/**
 * Keep request limits separate from the durable verification failure budgets.
 *
 * @internal
 */
final class StepUpRateLimitService
{
    public function __construct(private readonly RateLimiter $limiter) {}

    public function allows(Request $request, string $userId, bool $isVerify): bool
    {
        $phase = $isVerify ? 'verify' : 'begin';
        $limit = $isVerify ? Limit::perMinute(10) : Limit::perMinute(15);
        // The account limit does most of the work. Leave capacity for shared gateways.
        $gatewayLimit = $isVerify ? Limit::perMinute(200) : Limit::perMinute(300);
        $account = 'access:step-up:'.$phase.':account:'.StepUpStoreService::accountKey($userId);
        $ip = 'access:step-up:'.$phase.':ip:'.hash('sha256', (string) $request->ip());

        if ($this->limiter->tooManyAttempts($account, $limit->maxAttempts) || $this->limiter->tooManyAttempts($ip, $gatewayLimit->maxAttempts)) {
            return false;
        }

        $this->limiter->hit($account, $limit->decaySeconds);
        $this->limiter->hit($ip, $gatewayLimit->decaySeconds);

        return true;
    }

    /** Bound audit volume separately so failed navigations leave valid attempts usable. */
    public function allowsUnboundCallbackAudit(Request $request, ?string $userId): bool
    {
        $accountLimit = Limit::perMinute(5);
        $gatewayLimit = Limit::perMinute(100);
        $namespace = 'access:step-up:unbound-callback';

        if ($userId !== null) {
            $account = $namespace.':account:'.StepUpStoreService::accountKey($userId);

            if ($this->limiter->hit($account, $accountLimit->decaySeconds) > $accountLimit->maxAttempts) {
                return false;
            }
        }

        $ip = $namespace.':ip:'.hash('sha256', (string) $request->ip());

        return $this->limiter->hit($ip, $gatewayLimit->decaySeconds) <= $gatewayLimit->maxAttempts;
    }
}
