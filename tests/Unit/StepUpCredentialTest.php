<?php

declare(strict_types=1);

use Illuminate\Encryption\Encrypter;
use Illuminate\Support\Facades\Crypt;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpAttemptData;
use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Enums\StepUpMethodEnum as Method;
use Qiick\Access\Enums\StepUpRequirementEnum as Requirement;
use Qiick\Access\StepUp\StepUpCredentialService;
use Qiick\Access\StepUp\StepUpStateService;
use Qiick\Access\Tests\Support\FakeAuthenticatable;
use Qiick\Access\Tests\Support\FakeStepUpProductService;

function stepUpCredentialAttempt(Method $method, array $options, ?array $identity = null): StepUpAttemptData
{
    return new StepUpAttemptData($method, null, new StepUpActionData('test', 'record', Requirement::Strong), 'generation', now()->getTimestamp(), $options, $identity, false);
}

test('step-up passkey validation enforces both credential allow-lists and validates assertion shape', function (array $assertionOverrides, array $responseOverrides, array $options, ?string $handle): void {
    $credentials = new StepUpCredentialService(new FakeStepUpProductService);
    $factors = new StepUpFactorsData('generation', false, passkeyIds: ['key-id'], webauthnHandle: $handle);
    $attempt = stepUpCredentialAttempt(Method::Passkey, ['challenge' => 'example', ...$options]);
    $response = ['userHandle' => 'handle', 'authenticatorData' => base64_encode(str_repeat("\x00", 32)."\x05\x00"), ...$responseOverrides];
    $assertion = ['id' => 'key-id', 'rawId' => 'key-id', 'response' => $response, ...$assertionOverrides];

    expect($credentials->passkey(new FakeAuthenticatable, $factors, $attempt, $assertion))->toBeNull();
})->with([
    'missing id' => [['id' => null], [], ['allowCredentials' => [['id' => 'key-id']]], 'handle'],
    'raw credential differs' => [['rawId' => 'different'], [], ['allowCredentials' => [['id' => 'key-id']]], 'handle'],
    'no challenge allow-list' => [[], [], [], 'handle'],
    'invalid challenge allow-list' => [[], [], ['allowCredentials' => 'key-id'], 'handle'],
    'not in challenge options' => [[], [], ['allowCredentials' => [['id' => 'another']]], 'handle'],
    'in challenge options but no longer enrolled' => [['id' => 'another', 'rawId' => 'another'], [], ['allowCredentials' => [['id' => 'another']]], 'handle'],
    'missing response' => [['response' => null], [], ['allowCredentials' => [['id' => 'key-id']]], 'handle'],
    'invalid user handle shape' => [[], ['userHandle' => ['handle']], ['allowCredentials' => [['id' => 'key-id']]], 'handle'],
    'account has no matching user handle' => [[], [], ['allowCredentials' => [['id' => 'key-id']]], null],
    'authenticator data has invalid alphabet' => [[], ['authenticatorData' => 'not base64!'], ['allowCredentials' => [['id' => 'key-id']]], 'handle'],
    'otherwise valid authenticator data has trailing junk' => [[], ['authenticatorData' => base64_encode(str_repeat("\x00", 32)."\x05\x00").'!'], ['allowCredentials' => [['id' => 'key-id']]], 'handle'],
    'authenticator data is missing' => [[], ['authenticatorData' => null], ['allowCredentials' => [['id' => 'key-id']]], 'handle'],
    'authenticator data ends before flags' => [[], ['authenticatorData' => base64_encode(str_repeat("\0", 32))], ['allowCredentials' => [['id' => 'key-id']]], 'handle'],
]);

test('step-up uses only the signed flag byte and treats backup eligibility and state independently', function (int $flags, ?array $expected): void {
    $credentials = new StepUpCredentialService(new FakeStepUpProductService);
    $attempt = stepUpCredentialAttempt(Method::Passkey, ['challenge' => 'example', 'allowCredentials' => [['id' => 'key-id']]]);
    $factors = new StepUpFactorsData('generation', false, passkeyIds: ['key-id']);
    $data = str_repeat("\xff", 31)."\x00".chr($flags)."\x00";
    $assertion = ['id' => 'key-id', 'rawId' => 'key-id', 'response' => [
        'authenticatorData' => rtrim(strtr(base64_encode($data), '+/', '-_'), '='),
    ]];

    expect($credentials->passkey(new FakeAuthenticatable, $factors, $attempt, $assertion))->toBe($expected);
})->with([
    'device-bound' => [0x05, [false, false]],
    'eligible, not backed up' => [0x0D, [true, false]],
    'eligible and backed up' => [0x1D, [true, true]],
    'impossible backup state' => [0x15, null],
    'user not verified' => [0x01, null],
    'user not present' => [0x04, null],
]);

test('step-up OTP replay checks use the factor generation and exact skew window', function (): void {
    $this->freezeTime();
    $fixture = new FakeStepUpProductService;
    $service = new StepUpCredentialService($fixture);
    $state = new StepUpStateService([]);
    $user = new FakeAuthenticatable;
    $fixture->totpReplayExpiresAt = now()->getTimestamp();
    $factors = new StepUpFactorsData('initial', false, hasTotp: true, totpGeneration: 'totp-first');
    expect($service->totp($state, $user, $factors, '123456'))->toBeNull();
    $fixture->totpReplayExpiresAt++;
    expect($service->totp($state, $user, new StepUpFactorsData('initial', false, hasTotp: true), '123456'))->toBeNull()
        ->and($service->totp($state, $user, $factors, 'invalid'))->toBeNull()
        ->and($service->totp($state, $user, $factors, '123456'))->toBeTrue()
        ->and($service->totp($state, $user, $factors, '123456'))->toBeFalse()
        ->and($state->entries)->toBe(['otp:'.hash_hmac('sha256', 'totp-first:123456', Crypt::getKey()) => [
            'expires' => $fixture->totpReplayExpiresAt,
            'value' => true,
        ]]);
    $rotated = new StepUpFactorsData('initial', false, hasTotp: true, totpGeneration: 'totp-second');
    expect($service->totp($state, $user, $rotated, '123456'))->toBeTrue();
});

test('step-up never calls the OIDC exchange without both binding and a code', function (?array $identity, string $code): void {
    $fixture = new FakeStepUpProductService;
    $service = new StepUpCredentialService($fixture);
    expect($service->identity(stepUpCredentialAttempt(Method::IdentityProvider, [], $identity), $code))->toBeNull()
        ->and($fixture->oidcExchange)->toBe([]);
})->with([
    [null, 'example-code'],
    [['issuer' => 'https://idp.example.test', 'subject' => 'linked', 'nonce' => 'nonce', 'verifier' => 'verifier', 'redirect_uri' => '/callback'], ''],
]);

test('a live step-up claim survives app-key rotation for the rest of its replay window', function (): void {
    $this->freezeTime();
    $fixture = new FakeStepUpProductService;
    $fixture->totpReplayExpiresAt = now()->getTimestamp() + 30;
    $service = new StepUpCredentialService($fixture);
    $user = new FakeAuthenticatable;
    $factors = new StepUpFactorsData('generation', false, hasTotp: true, totpGeneration: 'totp-first');
    $state = new StepUpStateService([]);
    $encrypter = Crypt::getFacadeRoot();

    try {
        expect($service->totp($state, $user, $factors, '123456'))->toBeTrue();
        Crypt::swap((new Encrypter(random_bytes(32), 'aes-256-cbc'))->previousKeys([Crypt::getKey()]));
        expect($service->totp($state, $user, $factors, '123456'))->toBeFalse();

        $this->travel(30)->seconds();
        $fixture->totpReplayExpiresAt = now()->getTimestamp() + 30;
        expect($service->totp(new StepUpStateService($state->entries), $user, $factors, '123456'))->toBeTrue();
    } finally {
        Crypt::swap($encrypter);
    }
});
