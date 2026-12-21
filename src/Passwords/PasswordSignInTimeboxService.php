<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

use Carbon\CarbonInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Timebox;

/**
 * Pads rejected password sign-ins across account lookup and verification,
 * including the raw Argon2id compatibility check.
 *
 * @api
 */
final class PasswordSignInTimeboxService
{
    /**
     * The callback returns a user after all credential and eligibility checks,
     * or null for a rejected sign-in. Exceptions keep the same minimum delay.
     *
     * @template TUser of Authenticatable
     *
     * @param  callable(): (TUser|null)  $authenticate
     * @return TUser|null
     */
    public function authenticate(callable $authenticate): ?Authenticatable
    {
        $minimumMicroseconds = 500 * CarbonInterface::MICROSECONDS_PER_MILLISECOND;
        $maximumMicroseconds = 5 * CarbonInterface::MICROSECONDS_PER_SECOND;
        $configuredMicroseconds = config('auth.timebox_duration');
        $requestedMicroseconds = is_numeric($configuredMicroseconds) ? (float) $configuredMicroseconds : $minimumMicroseconds;
        // Bound the float before casting so values outside PHP's integer range cannot wrap.
        $microseconds = is_finite($requestedMicroseconds)
            ? (int) max($minimumMicroseconds, min($requestedMicroseconds, $maximumMicroseconds))
            : $minimumMicroseconds;

        return (new Timebox)->call(function (Timebox $timebox) use ($authenticate): ?Authenticatable {
            $user = $authenticate();

            if ($user !== null) {
                $timebox->returnEarly();
            }

            return $user;
        }, $microseconds);
    }
}
