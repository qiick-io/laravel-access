<?php

declare(strict_types=1);

use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Data\StepUpIdentityData;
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
    'linked identity preserves the saved recovery option' => [Requirement::ReplacePasskey, new StepUpFactorsData('v1', false, passkeyIds: ['passkey'], hasRecoveryCode: true, issuer: 'https://idp.example.test', subject: 'user'), [Method::IdentityProvider, Method::RecoveryCode]],
    'replacement enrollment requires a saved code and a lost passkey' => [Requirement::ReplacePasskey, new StepUpFactorsData('v1', false, false, ['passkey'], hasRecoveryCode: true), [Method::RecoveryCode]],
    'confirmed TOTP does not exclude replacement recovery' => [Requirement::ReplacePasskey, new StepUpFactorsData('v1', true, true, ['passkey'], hasRecoveryCode: true), [Method::RecoveryCode]],
    'recovery requires an enrolled passkey' => [Requirement::ReplacePasskey, new StepUpFactorsData('v1', false, hasRecoveryCode: true), []],
]);

test('step-up classifies verified AMR and issuer-specific ACR for strong provider confirmation', function (?string $acr, array $amr, string $issuer, bool $isAllowed): void {
    config(['access.step_up.oidc_mfa_acr' => ['https://idp.example.test' => ['urn:example:mfa', 'urn:example:webauthn']]]);
    $factors = new StepUpFactorsData('v1', true, issuer: $issuer, subject: 'linked');
    $identity = new StepUpIdentityData($issuer, 'linked', 'nonce', now()->getTimestamp(), $acr, $amr);

    expect((new StepUpMethodPolicy)->allowsIdentity(Requirement::Strong, $factors, $identity))->toBe($isAllowed);
})->with([
    'MFA' => [null, ['pwd', 'mfa'], 'https://idp.example.test', true],
    'hardware key' => [null, ['hwk'], 'https://idp.example.test', true],
    'software key alone' => [null, ['swk'], 'https://idp.example.test', false],
    'one-time password alone' => [null, ['otp'], 'https://idp.example.test', false],
    'agreed MFA level' => ['urn:example:mfa', [], 'https://idp.example.test', true],
    'second agreed level with password AMR' => ['urn:example:webauthn', ['pwd'], 'https://idp.example.test', true],
    'weak ACR does not erase strong AMR' => ['urn:example:basic', ['mfa'], 'https://idp.example.test', true],
    'missing claims' => [null, [], 'https://idp.example.test', false],
    'weak claims' => ['urn:example:basic', ['pwd', 'sms', 'MFA'], 'https://idp.example.test', false],
    'exact ACR required' => ['URN:example:mfa', [], 'https://idp.example.test', false],
    'same ACR at a different issuer' => ['urn:example:mfa', [], 'https://other.example.test', false],
]);

test('weak provider evidence follows the password-level floor', function (Requirement $requirement, bool $hasPasskey, bool $hasTotp, bool $isAllowed, bool $hasPassword = false): void {
    $issuer = 'https://idp.example.test';
    $factors = new StepUpFactorsData('v1', $hasPassword, $hasTotp, $hasPasskey ? ['enrolled'] : [], issuer: $issuer, subject: 'linked');
    $identity = new StepUpIdentityData($issuer, 'linked', 'nonce', now()->getTimestamp(), amr: ['pwd']);

    expect((new StepUpMethodPolicy)->allowsIdentity($requirement, $factors, $identity))->toBe($isAllowed);
})->with([
    [Requirement::Recent, true, true, true],
    [Requirement::FirstFactor, false, false, true],
    [Requirement::FirstFactor, true, false, false],
    [Requirement::FirstFactor, false, true, false],
    [Requirement::StrongOrPasswordOnly, false, false, false],
    'a usable local password does not lower provider assurance' => [Requirement::StrongOrPasswordOnly, false, false, false, true],
    [Requirement::StrongOrPasswordOnly, true, false, false],
    [Requirement::StrongOrPasswordOnly, false, true, false],
    [Requirement::Strong, false, false, false],
    [Requirement::ReplacePasskey, true, false, false],
]);
