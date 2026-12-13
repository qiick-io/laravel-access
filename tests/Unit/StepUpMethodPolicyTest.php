<?php

declare(strict_types=1);

use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Enums\StepUpMethodEnum as Method;
use Qiick\Access\Enums\StepUpRequirementEnum as Requirement;
use Qiick\Access\StepUp\StepUpMethodPolicy;

test('step-up eligibility follows the action and current enrollment', function (Requirement $requirement, StepUpFactorsData $factors, array $methods): void {
    expect((new StepUpMethodPolicy)->methods($requirement, $factors))->toBe($methods);
})->with([
    'default priority' => [Requirement::Recent, new StepUpFactorsData('v1', true, true, ['passkey']), [Method::Passkey, Method::Totp, Method::Password]],
    'only TOTP' => [Requirement::Recent, new StepUpFactorsData('v1', false, true), [Method::Totp]],
    'only passkey' => [Requirement::Recent, new StepUpFactorsData('v1', false, false, ['passkey']), [Method::Passkey]],
    'empty inventory' => [Requirement::Recent, new StepUpFactorsData('v1', false), []],
    'strong options' => [Requirement::Strong, new StepUpFactorsData('v1', true, true, ['passkey']), [Method::Passkey, Method::PasswordAndTotp]],
    'one password cannot change existing factors' => [Requirement::Strong, new StepUpFactorsData('v1', true), []],
    'only confirmed TOTP denies password-only exception' => [Requirement::StrongOrPasswordOnly, new StepUpFactorsData('v1', true, true), [Method::PasswordAndTotp]],
    'password alone can enroll a first factor' => [Requirement::FirstFactor, new StepUpFactorsData('v1', true), [Method::Password]],
    'first factor policy becomes strong when a factor is enrolled' => [Requirement::FirstFactor, new StepUpFactorsData('v1', true, false, ['passkey']), [Method::Passkey]],
    'SSO requires both linked identity fields' => [Requirement::Strong, new StepUpFactorsData('v1', false, issuer: 'https://idp.example.test'), []],
    'linked identity works when there are no local factors' => [Requirement::Strong, new StepUpFactorsData('v1', false, issuer: 'https://idp.example.test', subject: 'user'), [Method::IdentityProvider]],
    'linked identity works alongside a passkey' => [Requirement::Strong, new StepUpFactorsData('v1', false, passkeyIds: ['passkey'], issuer: 'https://idp.example.test', subject: 'user'), [Method::Passkey, Method::IdentityProvider]],
    'linked identity works alongside the password exception' => [Requirement::StrongOrPasswordOnly, new StepUpFactorsData('v1', true, issuer: 'https://idp.example.test', subject: 'user'), [Method::Password, Method::IdentityProvider]],
    'linked identity works for first factor enrollment' => [Requirement::FirstFactor, new StepUpFactorsData('v1', true, issuer: 'https://idp.example.test', subject: 'user'), [Method::Password, Method::IdentityProvider]],
    'linked password never qualifies for strict strong confirmation' => [Requirement::Strong, new StepUpFactorsData('v1', true, issuer: 'https://idp.example.test', subject: 'user'), [Method::IdentityProvider]],
    'linked TOTP qualifies for recent confirmation' => [Requirement::Recent, new StepUpFactorsData('v1', false, true, issuer: 'https://idp.example.test', subject: 'user'), [Method::Totp, Method::IdentityProvider]],
    'linked TOTP alone never qualifies for dangerous confirmation' => [Requirement::StrongOrPasswordOnly, new StepUpFactorsData('v1', false, true, issuer: 'https://idp.example.test', subject: 'user'), [Method::IdentityProvider]],
    'linked identity can authorize replacement without spending a recovery code' => [Requirement::ReplacePasskey, new StepUpFactorsData('v1', false, passkeyIds: ['passkey'], hasRecoveryCode: true, issuer: 'https://idp.example.test', subject: 'user'), [Method::IdentityProvider]],
    'replacement enrollment requires a saved code and a lost passkey' => [Requirement::ReplacePasskey, new StepUpFactorsData('v1', false, false, ['passkey'], hasRecoveryCode: true), [Method::RecoveryCode]],
    'recovery does not replace an available authenticator code' => [Requirement::ReplacePasskey, new StepUpFactorsData('v1', true, true, ['passkey'], hasRecoveryCode: true), []],
    'recovery requires an enrolled passkey' => [Requirement::ReplacePasskey, new StepUpFactorsData('v1', false, hasRecoveryCode: true), []],
]);
