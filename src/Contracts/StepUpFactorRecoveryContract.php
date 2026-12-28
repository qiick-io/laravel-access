<?php

declare(strict_types=1);

namespace Qiick\Access\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpFactorRecoveryData;

/**
 * Optional extension of the configured step-up product adapter for factor replacement.
 *
 * @api
 */
interface StepUpFactorRecoveryContract extends StepUpProductContract
{
    /**
     * Resolve policy from the actual route, account and current factors under
     * the account lock. Accept a saved recovery code only to replace a lost
     * factor. Return null for actions outside that replacement flow.
     */
    public function factorRecovery(Request $request, Authenticatable $user, StepUpActionData $action): ?StepUpFactorRecoveryData;
}
