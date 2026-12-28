<?php

declare(strict_types=1);

namespace Qiick\Access\Tests\Support;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Qiick\Access\Contracts\StepUpFactorRecoveryContract;
use Qiick\Access\Data\StepUpActionData;
use Qiick\Access\Data\StepUpFactorRecoveryData;
use Qiick\Access\Data\StepUpFactorsData;
use Qiick\Access\Data\StepUpIdentityData;
use Qiick\Access\Enums\StepUpMethodEnum;
use Qiick\Access\Enums\StepUpRequirementEnum;

final class FakeStepUpProductService implements StepUpFactorRecoveryContract
{
    public StepUpActionData $action;

    public StepUpFactorsData $factors;

    public ?StepUpFactorRecoveryData $recovery = null;

    public bool $isImpersonated = false;

    public bool $isPasskeyValid = true;

    public bool $hasRecoveryCode = true;

    public bool $acceptsAssurance = true;

    public ?StepUpIdentityData $identity = null;

    /** @var array<string, mixed> */
    public array $oidcParameters = [];

    /** @var list<array{string, ?StepUpMethodEnum, ?bool, ?bool}> */
    public array $audit = [];

    public int $notifications = 0;

    public bool $deniesAction = false;

    public ?\Closure $beforeFactors = null;

    public ?\Closure $afterAudit = null;

    public string $acceptedPassword = 'test-password';

    public array $oidcExchange = [];

    public ?int $totpReplayExpiresAt = null;

    public function __construct()
    {
        $this->action = new StepUpActionData('security', 'read', StepUpRequirementEnum::Recent, continuation: '/security');
        $this->factors = new StepUpFactorsData('initial', hasPassword: true);
    }

    public function allowsBrowserSession(Request $request): bool
    {
        return ! $this->isImpersonated;
    }

    public function action(Request $request, Authenticatable $user, ?string $reference): ?StepUpActionData
    {
        return ! $this->deniesAction && ($reference === null || $reference === 'context') ? $this->action : null;
    }

    public function factorRecovery(Request $request, Authenticatable $user, StepUpActionData $action): ?StepUpFactorRecoveryData
    {
        return $this->recovery;
    }

    public function factors(Request $request, Authenticatable $user): StepUpFactorsData
    {
        if ($this->beforeFactors !== null) {
            ($this->beforeFactors)();
        }

        return $this->factors;
    }

    public function verifiesPassword(Authenticatable $user, #[\SensitiveParameter] string $password): bool
    {
        return $password === $this->acceptedPassword;
    }

    public function totpReplayUntil(Authenticatable $user, #[\SensitiveParameter] string $code): ?int
    {
        return $code === '123456' ? ($this->totpReplayExpiresAt ?? now()->getTimestamp() + 90) : null;
    }

    public function passkeyOptions(Authenticatable $user): array
    {
        return ['challenge' => 'example', 'rpId' => 'localhost', 'userVerification' => 'preferred'];
    }

    public function verifiesPasskey(Authenticatable $user, #[\SensitiveParameter] array $assertion, array $options): bool
    {
        return $this->isPasskeyValid && $options['challenge'] === 'example';
    }

    public function consumeRecoveryCode(Authenticatable $user, #[\SensitiveParameter] string $code): bool
    {
        if (! $this->hasRecoveryCode || $code !== 'test-recovery-code') {
            return false;
        }
        $this->hasRecoveryCode = false;

        return true;
    }

    public function identityProviderUrl(string $issuer, string $redirectUri, array $parameters): string
    {
        $this->oidcParameters = $parameters;

        return $issuer.'/authorize?'.http_build_query($parameters);
    }

    public function identityProviderClaims(string $issuer, string $redirectUri, #[\SensitiveParameter] string $code, #[\SensitiveParameter] string $verifier): ?StepUpIdentityData
    {
        $this->oidcExchange = [$issuer, $redirectUri, $verifier];

        return $code === 'example-code' ? $this->identity : null;
    }

    public function acceptsIdentityAssurance(StepUpActionData $action, StepUpIdentityData $identity): bool
    {
        return $this->acceptsAssurance;
    }

    public function audit(Request $request, string $event, ?StepUpMethodEnum $method, ?bool $isBackupEligible = null, ?bool $isBackedUp = null): void
    {
        $this->audit[] = [$event, $method, $isBackupEligible, $isBackedUp];
        ($this->afterAudit)?->__invoke($event);
    }

    public function notifySessionTerminated(Authenticatable $user): void
    {
        $this->notifications++;
    }
}
