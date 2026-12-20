<?php

declare(strict_types=1);

namespace Qiick\Access\Passwords;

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
    /** The default floor products can also use for Laravel's session guard. */
    public static function minimumMicroseconds(): int
    {
        return 500_000;
    }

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
        $minimumMicroseconds = self::minimumMicroseconds();
        $microseconds = max($minimumMicroseconds, config()->integer('auth.timebox_duration', $minimumMicroseconds));

        return (new Timebox)->call(function (Timebox $timebox) use ($authenticate): ?Authenticatable {
            $user = $authenticate();

            if ($user !== null) {
                $timebox->returnEarly();
            }

            return $user;
        }, $microseconds);
    }
}
