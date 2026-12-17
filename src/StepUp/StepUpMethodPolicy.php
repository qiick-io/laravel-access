<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Data\StepUpIdentityData;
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
            $recoveryMethods = $hasPasskey && ! $factors->hasTotp && $factors->hasRecoveryCode ? [Method::RecoveryCode] : [];

            return [...$identityMethods, ...$recoveryMethods];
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

    /** Verified provider claims can satisfy the action's floor after method discovery. */
    public function allowsIdentity(Requirement $requirement, StepUpFactorsData $factors, StepUpIdentityData $identity): bool
    {
        if ($identity->issuer !== $factors->issuer || $identity->subject !== $factors->subject) {
            return false;
        }

        $allowsPasswordLevel = $requirement === Requirement::FirstFactor || $requirement === Requirement::StrongOrPasswordOnly;

        if ($requirement === Requirement::Recent
            || ($allowsPasswordLevel && $factors->passkeyIds === [] && ! $factors->hasTotp)) {
            return true;
        }

        if (array_intersect(['mfa', 'hwk'], $identity->amr) !== []) {
            return true;
        }

        $issuerLevels = config('access.step_up.oidc_mfa_acr', []);
        $agreedLevels = is_array($issuerLevels) ? ($issuerLevels[$identity->issuer] ?? null) : null;

        return is_array($agreedLevels) && $identity->acr !== null && $identity->acr !== ''
            && in_array($identity->acr, $agreedLevels, true);
    }
}
