<?php

declare(strict_types=1);

namespace Qiick\Access\Testing;

use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\Access\Contracts\TwoFactorPolicyContract;

/**
 * Models optional, available two-factor authentication in tests unrelated to enrolment.
 *
 * @api
 */
final class FakeTwoFactorPolicy implements TwoFactorPolicyContract
{
    public function isRequired(Authenticatable $user): bool
    {
        return false;
    }

    public function hasUsableFactor(Authenticatable $user): bool
    {
        return true;
    }

    public function isAnyMethodEnabled(): bool
    {
        return true;
    }
}
