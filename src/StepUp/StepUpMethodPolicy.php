<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Enums\StepUpMethodEnum as Method;
use Qiick\Access\Enums\StepUpRequirementEnum as Requirement;

/**
 * Browser capabilities only affect presentation. Enrollment sets the assurance floor.
 *
 * @internal
 */
final class StepUpMethodPolicy
{
    /** @return list<Method> */
    public function methods(Requirement $requirement, StepUpFactorsData $factors): array
    {
        if ($factors->isRecoveredSession) {
            return [];
        }

        $hasPasskey = $factors->passkeyIds !== [];
        $hasLocalFactor = $hasPasskey || $factors->hasTotp;
        $hasIdentityProvider = $factors->issuer !== null && $factors->subject !== null;
        $hasPasswordOnly = $factors->hasPassword && ! $hasLocalFactor;
        $identityMethods = $hasIdentityProvider ? [Method::IdentityProvider] : [];

        if ($requirement === Requirement::ReplacePasskey) {
            if ($hasIdentityProvider) {
                return $identityMethods;
            }

            return $hasPasskey && ! $factors->hasTotp && $factors->hasRecoveryCode ? [Method::RecoveryCode] : [];
        }

        if ($requirement === Requirement::FirstFactor && $hasPasswordOnly) {
            return [Method::Password, ...$identityMethods];
        }

        $methods = $hasPasskey ? [Method::Passkey] : [];

        if ($requirement === Requirement::Recent) {
            if ($factors->hasTotp) {
                $methods[] = Method::Totp;
            }

            if ($factors->hasPassword) {
                $methods[] = Method::Password;
            }

            return [...$methods, ...$identityMethods];
        }

        if ($factors->hasPassword && $factors->hasTotp) {
            $methods[] = Method::PasswordAndTotp;
        }

        if ($requirement === Requirement::StrongOrPasswordOnly && $hasPasswordOnly) {
            $methods[] = Method::Password;
        }

        return [...$methods, ...$identityMethods];
    }
}
