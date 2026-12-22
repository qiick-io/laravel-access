<?php

declare(strict_types=1);

namespace Qiick\Access\StepUp;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Crypt;
use Qiick\Access\Contracts\StepUpProductContract;
use Qiick\Access\Data\StepUpAttemptData;
use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Data\StepUpIdentityData;

/**
 * Validate factor-specific evidence before a common confirmation can be issued.
 *
 * @internal
 */
final class StepUpCredentialService
{
    private const int USER_VERIFIED = 0x04;

    private const int USER_PRESENT = 0x01;

    private const int FLAGS_OFFSET = 32;

    public function __construct(private readonly StepUpProductContract $product) {}

    /** @param array<array-key, mixed> $assertion
     * @return array{bool, bool}|null
     */
    public function passkey(Authenticatable $user, StepUpFactorsData $factors, StepUpAttemptData $attempt, #[\SensitiveParameter] array $assertion): ?array
    {
        $credentialId = $assertion['id'] ?? null;
        $response = $assertion['response'] ?? null;
        $allowed = $attempt->options['allowCredentials'] ?? [];

        if (! is_string($credentialId) || ($assertion['rawId'] ?? null) !== $credentialId
            || ! is_array($allowed) || ! in_array($credentialId, array_column($allowed, 'id'), true)
            || ! in_array($credentialId, $factors->passkeyIds, true) || ! is_array($response)) {
            return null;
        }

        $handle = $response['userHandle'] ?? null;

        if ($handle !== null && (! is_string($handle) || $factors->webauthnHandle === null || ! hash_equals($factors->webauthnHandle, $handle))) {
            return null;
        }

        $encoded = $response['authenticatorData'] ?? null;
        $authenticatorData = is_string($encoded) ? base64_decode(strtr($encoded, '-_', '+/'), true) : false;

        if ($authenticatorData === false || strlen($authenticatorData) <= self::FLAGS_OFFSET) {
            return null;
        }

        $flags = ord($authenticatorData[self::FLAGS_OFFSET]);
        // The signed BE and BS bits form one state. BS without BE is invalid.
        $backupState = match ($flags & 0x18) {
            0x00 => [false, false],
            0x08 => [true, false],
            0x18 => [true, true],
            default => null,
        };

        if (($flags & self::USER_VERIFIED) === 0 || ($flags & self::USER_PRESENT) === 0 || $backupState === null
            || ! $this->product->verifiesPasskey($user, $assertion, $attempt->options)) {
            return null;
        }

        return $backupState;
    }

    /** Null denotes an invalid code, false denotes replay of a valid code. */
    public function totp(StepUpStateService $state, Authenticatable $user, StepUpFactorsData $factors, #[\SensitiveParameter] string $code): ?bool
    {
        $expires = $this->product->totpReplayUntil($user, $code);

        if ($factors->totpGeneration === null || $expires === null || $expires <= now()->getTimestamp()) {
            return null;
        }
        $claim = $factors->totpGeneration.':'.$code;
        $key = 'otp:'.hash_hmac('sha256', $claim, Crypt::getKey());

        if ($state->get($key) === true) {
            return false;
        }

        // The claim belongs to the validated code's replay window, including
        // when its encrypted account state has moved to a newer app key.
        foreach (Crypt::getPreviousKeys() as $previous) {
            if (is_string($previous) && $state->get('otp:'.hash_hmac('sha256', $claim, $previous)) === true) {
                return false;
            }
        }

        $state->put($key, true, $expires);

        return true;
    }

    public function identity(StepUpAttemptData $attempt, #[\SensitiveParameter] string $code): ?StepUpIdentityData
    {
        $binding = $attempt->identity;

        if ($binding === null || $code === '') {
            return null;
        }

        $claims = $this->product->identityProviderClaims($binding['issuer'], $binding['redirect_uri'], $code, $binding['verifier']);
        $skew = config()->integer('access.step_up.oidc_clock_skew');

        if ($claims === null || $claims->issuer !== $binding['issuer'] || $claims->subject !== $binding['subject']
            || ! hash_equals($binding['nonce'], $claims->nonce) || $claims->authenticatedAt < $attempt->startedAt - $skew
            || $claims->authenticatedAt > now()->getTimestamp() + $skew
            || ! $this->product->acceptsIdentityAssurance($attempt->action, $claims)) {
            return null;
        }

        return $claims;
    }
}
