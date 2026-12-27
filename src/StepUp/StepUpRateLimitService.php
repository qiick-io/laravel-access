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

    /**
     * Bound verify submissions before they read any state. Kept apart from the
     * verification limit, so a submission without a live attempt never spends
     * the budget of a real one.
     */
    public function allowsVerifySubmission(string $userId): bool
    {
        return $this->hitWithin(['access:step-up:verify-submission:account:'.StepUpStoreService::accountKey($userId) => Limit::perMinute(60)]);
    }

    /** Bound audit volume separately so failed navigations leave valid attempts usable. */
    public function allowsUnboundCallbackAudit(Request $request, ?string $userId): bool
    {
        $namespace = 'access:step-up:unbound-callback';
        $limits = [$namespace.':ip:'.hash('sha256', (string) $request->ip()) => Limit::perMinute(100)];

        if ($userId !== null) {
            $limits[$namespace.':account:'.StepUpStoreService::accountKey($userId)] = Limit::perMinute(5);
        }

        return $this->hitWithin($limits);
    }

    /**
     * Check every limit before counting on any: on the database cache each hit
     * locks and writes a row.
     *
     * @param  non-empty-array<string, Limit>  $limits
     */
    private function hitWithin(array $limits): bool
    {
        foreach ($limits as $key => $limit) {
            if ($this->limiter->tooManyAttempts($key, $limit->maxAttempts)) {
                return false;
            }
        }

        // Concurrent requests can pass the check together, so the count decides.
        foreach ($limits as $key => $limit) {
            if ($this->limiter->hit($key, $limit->decaySeconds) > $limit->maxAttempts) {
                return false;
            }
        }

        return true;
    }
}
